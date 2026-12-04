package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.crypto.StreamCipher
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.Manifest
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.PartLayout
import com.yellowdking.synctool.envelope.ReceivedBlob
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.TransferCheckpoint
import com.yellowdking.synctool.envelope.TransferEvent
import java.io.File
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

private const val WATCH_DEDUP_FIFO_CAP: Int = 4096

internal suspend fun SyncClient.watchInboxInternal(
    initialSinceTs: Long?,
    onEvent: suspend (InboxWatchEvent) -> Unit,
) {
    val st = ensureInitialized()
    var sinceTs = initialSinceTs?.coerceAtLeast(0L)
        ?: (transport.relayAuthUnixNow() - 1L).coerceAtLeast(0L)
    val seenItems = LinkedHashSet<String>()
    var usePoll = false
    var pollCyclesSinceSse = 0
    var healed404 = false
    var backoffMs = 250L

    fun recordAndCheckDup(itemId: String): Boolean {
        if (itemId.isEmpty()) return false
        if (seenItems.contains(itemId)) return true
        if (seenItems.size >= WATCH_DEDUP_FIFO_CAP) {
            val eldest = seenItems.iterator().next()
            seenItems.remove(eldest)
        }
        seenItems.add(itemId)
        return false
    }

    while (true) {
        currentCoroutineContext().ensureActive()
        // Always query max(0, sinceTs - 1) across reconnect/poll boundaries so same-second commits are never dropped (`ST-P1-9`)
        val querySince = (sinceTs - 1L).coerceAtLeast(0L)

        if (!usePoll) {
            val path = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/events?mode=sse&since_ts=$querySince"
            val streamStartMs = System.currentTimeMillis()
            var gotReconnect = false
            try {
                transport.withSignedStream(
                    method = "GET",
                    pathAndQuery = path,
                    opts = mailboxAuthOpts(st, acceptSse = true),
                ) { httpResp ->
                    healed404 = false
                    backoffMs = 250L
                    transport.consumeSseStream(httpResp) { ev ->
                        when (ev.event) {
                            "new_item" -> {
                                val item = runCatching {
                                    ManifestCodec.json.decodeFromString(InboxWatchEvent.serializer(), ev.data)
                                }.getOrNull() ?: return@consumeSseStream
                                if (item.createdAt > sinceTs) {
                                    sinceTs = item.createdAt
                                }
                                if (!recordAndCheckDup(item.itemId)) {
                                    onEvent(item)
                                }
                            }
                            "reconnect" -> {
                                gotReconnect = true
                                throw StopSseException
                            }
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (se: SyncError) {
                if (isMailboxNotFoundError(se) && !healed404) {
                    healed404 = true
                    if (runCatching { syncMailboxInternal(st).registered }.getOrDefault(false)) {
                        continue
                    }
                }
                if (se.isAuthError || se.isSecurityAlert || se.isVersionMismatch ||
                    se.code == ErrorCode.ERR_SPOOL_DISABLED || se.code == ErrorCode.ERR_NOT_FOUND
                ) {
                    throw se
                }
                usePoll = true
                pollCyclesSinceSse = 0
                delayWithRetryAfter(se, backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(5_000L)
                continue
            }

            if (!gotReconnect && System.currentTimeMillis() - streamStartMs < 1_000L) {
                usePoll = true
                pollCyclesSinceSse = 0
                delay(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(5_000L)
            }
            continue
        }

        // Long-Poll fallback (periodically re-attempts SSE every 6 cycles)
        val pollPath = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/events?mode=poll&wait_sec=20&since_ts=$querySince"
        val resp = try {
            transport.doControl("GET", pollPath, opts = mailboxAuthOpts(st))
        } catch (ce: CancellationException) {
            throw ce
        } catch (se: SyncError) {
            if (isMailboxNotFoundError(se) && !healed404) {
                healed404 = true
                if (runCatching { syncMailboxInternal(st).registered }.getOrDefault(false)) {
                    continue
                }
            }
            if (se.isAuthError || se.isSecurityAlert || se.isVersionMismatch ||
                se.code == ErrorCode.ERR_SPOOL_DISABLED || se.code == ErrorCode.ERR_NOT_FOUND
            ) {
                throw se
            }
            delayWithRetryAfter(se, backoffMs)
            backoffMs = (backoffMs * 2).coerceAtMost(5_000L)
            continue
        }

        healed404 = false
        backoffMs = 250L
        val out = try {
            ManifestCodec.json.decodeFromString(
                MailboxPollResp.serializer(),
                String(resp.body, StandardCharsets.UTF_8),
            )
        } catch (e: Exception) {
            throw SyncError(ErrorCode.ERR_BAD_REQUEST, httpStatus = resp.statusCode, rawMessage = "decode mailbox poll", rawCause = e)
        }
        for (item in out.items) {
            if (item.createdAt > sinceTs) sinceTs = item.createdAt
            if (!recordAndCheckDup(item.itemId)) {
                onEvent(item)
            }
        }
        if (out.serverTs > sinceTs) {
            sinceTs = out.serverTs
        }
        pollCyclesSinceSse++
        if (pollCyclesSinceSse >= 6) {
            usePoll = false
            pollCyclesSinceSse = 0
        }
    }
}

// --- Streaming Blob Verification & Resumable Checkpoints (`ST-P0-2` Hardened) ---

internal suspend fun SyncClient.pullAndVerifyBlobs(
    st: SyncClient.InitializedState,
    itemId: String,
    expiresAt: Long,
    msgIdRaw16: ByteArray,
    manifest: Manifest,
    partMap: Map<Int, PartLayout>,
    totalBytes: Long,
    initialDoneBytes: Long,
    mode: String,
    blocksPerChunk: Int = 0,
    streamChunkToSink: suspend (partId: Int, txIdx: Int, onSlice: (ByteArray, Int) -> Unit) -> Long,
    onProgress: ((TransferEvent) -> Unit)?,
): List<ReceivedBlob> {
    if (partMap.size != 1 + manifest.blobs.size || !partMap.containsKey(0)) {
        throw SyncError(
            code = ErrorCode.ERR_MANIFEST_INVALID,
            rawMessage = "part layout count (${partMap.size}) does not match 1 + manifest.blobs.size (${1 + manifest.blobs.size})",
        )
    }
    if (manifest.blobs.isEmpty()) return emptyList()

    val seenBlobPartIds = HashSet<Int>(manifest.blobs.size)
    for (blob in manifest.blobs) {
        if (blob.partId <= 0 || !seenBlobPartIds.add(blob.partId)) {
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "invalid or duplicate blob part_id=${blob.partId}")
        }
        val layout = partMap[blob.partId]
            ?: throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "missing part layout for part_id=${blob.partId}")
        val wantEnc = StreamCipher.encryptedPartSize(blob.size)
        val totalBlocks = StreamCipher.totalBlocks(blob.size)
        if (layout.totalBytes != wantEnc || layout.chunkCount < 1 || layout.chunkCount.toLong() > totalBlocks.toLong()) {
            throw SyncError(
                code = ErrorCode.ERR_MANIFEST_INVALID,
                rawMessage = "part_id=${blob.partId} layout (bytes=${layout.totalBytes}, chunks=${layout.chunkCount}) mismatches signed blob size (${blob.size} -> enc=$wantEnc, blocks=$totalBlocks)",
            )
        }
        if (blocksPerChunk > 0) {
            val wantChunks = StreamCipher.transportChunkCount(wantEnc, blocksPerChunk)
            if (layout.chunkCount != wantChunks) {
                throw SyncError(
                    code = ErrorCode.ERR_MANIFEST_INVALID,
                    rawMessage = "part_id=${blob.partId} chunk_count (${layout.chunkCount}) does not match expected $wantChunks",
                )
            }
        }
    }

    ensureSafeRealDir(st.tempDir)
    val msgDir = File(st.tempDir, manifest.msgId)
    ensureSafeRealDir(msgDir)
    trackMsgDir(msgDir)

    var doneBytes = initialDoneBytes
    val startedAtNs = System.nanoTime()
    val out = ArrayList<ReceivedBlob>(manifest.blobs.size)

    for (blob in manifest.blobs) {
        currentCoroutineContext().ensureActive()
        val layout = partMap.getValue(blob.partId)
        val wantEnc = StreamCipher.encryptedPartSize(blob.size)
        val totalBlocks = StreamCipher.totalBlocks(blob.size)

        val partFile = File(msgDir, "part_${blob.partId}.part")
        val verifiedFile = File(msgDir, "part_${blob.partId}.verified")

        if (mode == DeliveryMode.SPOOL && withContext(Dispatchers.IO) { verifyExistingFileSha256(verifiedFile, blob.size, blob.sha256) }) {
            doneBytes += wantEnc
            out.add(
                ReceivedBlob(
                    descriptor = blob,
                    safeFile = verifiedFile,
                    safeName = ManifestCodec.sanitizeFilename(blob.name),
                )
            )
            continue
        }

        val rawKey = try {
            KeysAndAuth.b64uDecode(blob.key)
        } catch (_: Exception) {
            msgDir.deleteRecursively()
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "invalid blob key")
        }
        val (encKey, np) = try {
            StreamCipher.deriveBlobPartKeys(msgIdRaw16, blob.partId, rawKey)
        } finally {
            KeysAndAuth.zeroBytes(rawKey)
        }
        val sc = StreamCipher(encKey, np, msgIdRaw16, blob.partId)
        KeysAndAuth.zeroBytes(encKey, np)

        var currentTx = 0
        var resumed = false
        try {
            if (Files.exists(partFile.toPath(), LinkOption.NOFOLLOW_LINKS) &&
                (!Files.isRegularFile(partFile.toPath(), LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(partFile.toPath()))
            ) {
                msgDir.deleteRecursively()
                throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "refusing non-regular temp part file")
            }

            var startTx = 0
            var initialBlkIdx = 0u
            if (mode == DeliveryMode.SPOOL) {
                val cp = keyStore.getCheckpoint("recv", manifest.msgId, blob.partId)
                if (cp != null &&
                    (cp.itemId.isEmpty() || cp.itemId == itemId) &&
                    cp.nextTxIdx in 1 until layout.chunkCount &&
                    cp.nextBlockIdx in 1L until totalBlocks.toLong()
                ) {
                    val expectedPartialPlaintext = cp.nextBlockIdx * StreamCipher.CHUNK_PLAINTEXT_MAX.toLong()
                    if (partFile.exists() && partFile.isFile && partFile.length() == expectedPartialPlaintext) {
                        startTx = cp.nextTxIdx
                        initialBlkIdx = cp.nextBlockIdx.toUInt()
                        resumed = true
                    }
                }
            }
            currentTx = startTx

            var partDone = if (resumed) initialBlkIdx.toLong() * StreamCipher.CHUNK_CIPHERTEXT_MAX.toLong() else 0L
            if (resumed) {
                doneBytes += partDone
            }

            var sawFinal = false
            withContext(Dispatchers.IO) {
                RandomAccessFile(partFile, "rw").use { raf ->
                    if (resumed) {
                        raf.seek(raf.length())
                    } else {
                        raf.setLength(0L)
                    }
                    val fileSink = object : OutputStream() {
                        override fun write(b: Int) = raf.write(b)
                        override fun write(b: ByteArray, off: Int, len: Int) = raf.write(b, off, len)
                    }
                    val dec = RollingBlockDecryptor(sc, totalBlocks, initialBlkIdx, fileSink)

                    for (tx in startTx until layout.chunkCount) {
                        currentTx = tx
                        dec.ensureNotFinalBeforeChunk()
                        var chunkBytesSeen = 0L
                        try {
                            streamChunkToSink(blob.partId, tx) { slice, len ->
                                chunkBytesSeen += len.toLong()
                                if (partDone + chunkBytesSeen > wantEnc) {
                                    throw SyncError(
                                        code = ErrorCode.ERR_MANIFEST_INVALID,
                                        rawMessage = "part_id=${blob.partId} ciphertext stream exceeded signed EncryptedPartSize ($wantEnc)",
                                    )
                                }
                                dec.feedSlice(slice, len)
                            }
                        } catch (se: SyncError) {
                            if (se.isSecurityAlert || se.code == ErrorCode.ERR_MANIFEST_INVALID || se.code == ErrorCode.ERR_CANCELLED) {
                                throw se
                            }
                            if (mode == DeliveryMode.SPOOL && tx > 0) {
                                throw SyncError(
                                    code = ErrorCode.ERR_INTERRUPTED_RESUMABLE,
                                    retryable = true,
                                    rawMessage = "blob download interrupted with checkpoint saved",
                                    rawCause = se,
                                )
                            }
                            throw se
                        }

                        if (chunkBytesSeen == 0L) {
                            throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "empty transport chunk")
                        }
                        dec.finishTransportChunk()

                        partDone += chunkBytesSeen
                        doneBytes += chunkBytesSeen

                        if (mode == DeliveryMode.SPOOL && tx + 1 < layout.chunkCount) {
                            keyStore.putCheckpoint(
                                TransferCheckpoint(
                                    direction = "recv", msgId = manifest.msgId, itemId = itemId,
                                    partId = blob.partId, nextTxIdx = tx + 1, nextBlockIdx = dec.blkIdx.toLong(),
                                    expiresAt = expiresAt,
                                )
                            )
                        }

                        if (onProgress != null) {
                            val elapsedSec = ((System.nanoTime() - startedAtNs) / 1_000_000_000.0).coerceAtLeast(0.001)
                            val bps = (doneBytes / elapsedSec).toLong()
                            onProgress(
                                TransferEvent(
                                    stage = "transferring", direction = "recv", mode = mode, msgId = manifest.msgId,
                                    partId = blob.partId, partsTotal = partMap.size, bytesDone = doneBytes,
                                    bytesTotal = totalBytes, partBytesDone = partDone, partBytesTotal = layout.totalBytes,
                                    speedBps = bps, resumed = resumed,
                                )
                            )
                        }
                    }

                    sawFinal = dec.sawFinal
                    raf.fd.sync()
                }
            }

            if (!sawFinal || partDone != wantEnc) {
                msgDir.deleteRecursively()
                keyStore.deleteCheckpoint("recv", manifest.msgId, blob.partId)
                throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "blob stream missing authenticated final block")
            }

            val shaMatches = withContext(Dispatchers.IO) {
                verifyExistingFileSha256(partFile, blob.size, blob.sha256)
            }
            if (!shaMatches) {
                msgDir.deleteRecursively()
                keyStore.deleteCheckpoint("recv", manifest.msgId, blob.partId)
                throw SyncError(ErrorCode.ERR_HASH_MISMATCH, rawMessage = "part_id=${blob.partId} size/sha256 mismatch")
            }

            keyStore.deleteCheckpoint("recv", manifest.msgId, blob.partId)
            withContext(Dispatchers.IO) {
                atomicMoveWithRetry(partFile, verifiedFile)
            }

            out.add(
                ReceivedBlob(
                    descriptor = blob,
                    safeFile = verifiedFile,
                    safeName = ManifestCodec.sanitizeFilename(blob.name),
                )
            )
        } catch (se: SyncError) {
            if (mode == DeliveryMode.PIPE || (se.code != ErrorCode.ERR_INTERRUPTED_RESUMABLE && !se.retryable)) {
                runCatching { msgDir.deleteRecursively() }
                keyStore.deleteCheckpoint("recv", manifest.msgId, blob.partId)
            } else if (!resumed && currentTx == 0) {
                runCatching { partFile.delete() }
            }
            throw se
        } catch (t: Throwable) {
            if (mode == DeliveryMode.PIPE) {
                runCatching { msgDir.deleteRecursively() }
            } else if (!resumed && currentTx == 0) {
                runCatching { partFile.delete() }
            }
            throw t
        } finally {
            sc.zero()
        }
    }
    return out
}
