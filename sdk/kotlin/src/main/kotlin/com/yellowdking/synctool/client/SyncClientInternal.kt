package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.HandshakeResult
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.crypto.SealedHeader
import com.yellowdking.synctool.crypto.SealedHeaderOpenResult
import com.yellowdking.synctool.crypto.StreamCipher
import com.yellowdking.synctool.envelope.BlobDescriptor
import com.yellowdking.synctool.envelope.BlobInput
import com.yellowdking.synctool.envelope.DEFAULT_SEEN_MSG_RETENTION_DAYS
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.Manifest
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.PairBindPayload
import com.yellowdking.synctool.envelope.ParcelInput
import com.yellowdking.synctool.envelope.PartLayout
import com.yellowdking.synctool.envelope.SenderInfo
import com.yellowdking.synctool.envelope.SyncError
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonPrimitive

internal class ActiveRoomSession(
    val roomId: String,
    val pipeId: String,
    val token: String,
    var lastSeq: Int,
    val hs: HandshakeResult,
)

internal class LocalPairBindBundle(
    val payload: PairBindPayload,
    val inboundTokenId: String,
    val inboundTokenHash: String,
)

internal class PreparedBlob(
    val partId: Int,
    val blobKey32: ByteArray,
    val desc: BlobDescriptor,
    val input: BlobInput,
)

internal class PreparedParcel(
    val msgIdRaw: ByteArray,
    val msgId: String,
    val createdAt: Long,
    val manifest: Manifest,
    val manifestUtf8: ByteArray,
    val manifestPad: ByteArray,
    val manifestSha256: ByteArray,
    val blobs: List<PreparedBlob>,
    val parts: List<PartLayout>,
    val totalEnc: Long,
) {
    fun zero() {
        KeysAndAuth.zeroBytes(manifestUtf8, manifestPad)
        for (b in blobs) {
            KeysAndAuth.zeroBytes(b.blobKey32)
        }
    }
}

private const val MAX_FUTURE_CREATED_AT_SKEW_SEC: Long = 600L

internal fun mailboxAuthOpts(
    st: SyncClient.InitializedState,
    acceptSse: Boolean = false,
): RequestAuthOptions = RequestAuthOptions(
    mailboxId = st.mailboxKeys.mailboxId,
    mailboxAuthSeed32 = st.mailboxKeys.authSeed,
    acceptSse = acceptSse,
)

// --- Replay Guard, SealedHeader Verification, Parcel Preparation & Storage Helpers ---

internal suspend fun SyncClient.claimInFlightMsgId(msgId: String) {
    val norm = msgId.lowercase()
    inFlightMutex.withLock {
        if (!inFlightMsgIds.add(norm)) {
            throw SyncError(
                code = ErrorCode.ERR_MSG_REPLAY_DETECTED,
                rawMessage = "msg_id is already being processed concurrently",
                rawDetails = mapOf("msg_id" to JsonPrimitive(norm)),
            )
        }
    }
}

internal suspend fun SyncClient.releaseInFlightMsgId(msgId: String) {
    val norm = msgId.lowercase()
    inFlightMutex.withLock {
        inFlightMsgIds.remove(norm)
    }
}

internal suspend fun SyncClient.openAndVerifySealedHeader(
    st: SyncClient.InitializedState,
    hdrBytes: ByteArray,
): SealedHeaderOpenResult {
    val (_, msgIdHex) = try {
        SealedHeader.parseClearHeaderMsgId(hdrBytes)
    } catch (e: CryptoException) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "parse sealed_header", rawCause = e)
    }
    if (keyStore.hasSeenMsgId(msgIdHex)) {
        throw SyncError(
            code = ErrorCode.ERR_MSG_REPLAY_DETECTED,
            rawMessage = "msg_id already processed (replay rejected)",
            rawDetails = mapOf("msg_id" to JsonPrimitive(msgIdHex)),
        )
    }

    // Snapshot non-revoked trusted sender device cards before synchronous crypto open
    val candidateDevices = keyStore.listDevices().associateBy { it.deviceId.lowercase() }
    val opened = try {
        SealedHeader.open0RttHeader(st.deviceKeys, hdrBytes) { senderId ->
            val card = candidateDevices[senderId.lowercase()]
            if (card == null || card.revoked) {
                null
            } else {
                runCatching { KeysAndAuth.b64uDecode(card.signPk) }.getOrNull()?.takeIf { it.size == 32 }
            }
        }
    } catch (e: CryptoException.UntrustedSender) {
        throw SyncError(ErrorCode.ERR_DEVICE_UNTRUSTED, rawMessage = "sender device untrusted or revoked", rawCause = e)
    } catch (e: CryptoException.DecryptFailed) {
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt sealed_header", rawCause = e)
    } catch (e: CryptoException) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "verify sealed_header", rawCause = e)
    }

    // Enforce signed `created_at` freshness window `[max(now - 30*86400, watermark), now + 600]` (`ST-P1-7`)
    val nowSec = System.currentTimeMillis() / 1000L
    val watermark = keyStore.getReplayWatermark()
    val minAllowed = maxOf(0L, nowSec - DEFAULT_SEEN_MSG_RETENTION_DAYS * 86_400L, watermark)
    val maxAllowed = nowSec + MAX_FUTURE_CREATED_AT_SKEW_SEC
    if (opened.createdAt < minAllowed || opened.createdAt > maxAllowed) {
        opened.zero()
        throw SyncError(
            code = ErrorCode.ERR_MSG_REPLAY_DETECTED,
            rawMessage = "sealed_header created_at (${opened.createdAt}) outside freshness window [$minAllowed, $maxAllowed]",
            rawDetails = mapOf(
                "msg_id" to JsonPrimitive(opened.msgId),
                "created_at" to JsonPrimitive(opened.createdAt),
            ),
        )
    }
    return opened
}

internal suspend fun SyncClient.prepareParcel(
    st: SyncClient.InitializedState,
    input: ParcelInput,
    blocksPerChunk: Int,
): PreparedParcel = withContext(Dispatchers.IO) {
    if (input.blobs.size > ManifestCodec.MAX_BLOBS) {
        throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "blobs count exceeds max ${ManifestCodec.MAX_BLOBS}")
    }
    val bpc = if (blocksPerChunk <= 0) 16 else blocksPerChunk
    val msgIdRaw = KeysAndAuth.randomBytes(KeysAndAuth.MSG_ID_RAW_SIZE)
    val msgIdHex = KeysAndAuth.toLowerHex(msgIdRaw)

    val parcelAppId = input.appId.ifBlank { appId }
    val schema = input.schema.ifBlank { "generic.parcel.v1" }
    // Pure local wall-clock for E2EE signed timestamps (`ST-P1-6`)
    val createdAt = System.currentTimeMillis() / 1000L

    val blobs = ArrayList<PreparedBlob>(input.blobs.size)
    val descs = ArrayList<BlobDescriptor>(input.blobs.size)
    val hashBuf = ByteArray(64 * 1024)

    try {
        for ((idx, bi) in input.blobs.withIndex()) {
            currentCoroutineContext().ensureActive()
            val partId = idx + 1
            val (stream, _) = bi.openStream()
            val md = MessageDigest.getInstance("SHA-256")
            var counted = 0L
            try {
                stream.use { ins ->
                    while (true) {
                        val r = ins.read(hashBuf)
                        if (r < 0) break
                        if (r > 0) {
                            md.update(hashBuf, 0, r)
                            counted += r.toLong()
                        }
                    }
                }
            } catch (se: SyncError) {
                throw se
            } catch (e: Exception) {
                throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "hash blob stream", rawCause = e)
            }
            val blobKey = KeysAndAuth.randomBytes(32)
            val desc = BlobDescriptor(
                partId = partId,
                role = bi.role.ifEmpty { "file" },
                name = bi.name.ifEmpty { "part_$partId.bin" },
                mime = bi.mime.ifEmpty { "application/octet-stream" },
                size = counted,
                sha256 = KeysAndAuth.toLowerHex(md.digest()),
                key = KeysAndAuth.b64uEncode(blobKey),
                encoding = bi.encoding.ifEmpty { "identity" },
                meta = bi.meta,
            )
            blobs.add(PreparedBlob(partId = partId, blobKey32 = blobKey, desc = desc, input = bi))
            descs.add(desc)
        }

        val manifest = Manifest(
            envelopeVersion = ManifestCodec.ENVELOPE_VERSION,
            msgId = msgIdHex,
            appId = parcelAppId,
            schema = schema,
            createdAt = createdAt,
            sender = SenderInfo(deviceId = st.deviceKeys.deviceId, label = st.deviceLabel, platform = platform),
            inlinePayload = input.inlinePayload,
            blobs = descs,
        )
        val manifestUtf8 = ManifestCodec.marshalManifest(manifest)
        val manifestPad = try {
            StreamCipher.padManifest(manifestUtf8)
        } catch (e: CryptoException) {
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "pad manifest", rawCause = e)
        }
        val manifestSha = KeysAndAuth.sha256(manifestUtf8)

        val parts = ArrayList<PartLayout>(1 + blobs.size)
        val p0Enc = StreamCipher.encryptedPartSize(manifestPad.size.toLong())
        parts.add(PartLayout(partId = 0, totalBytes = p0Enc, chunkCount = StreamCipher.transportChunkCount(p0Enc, bpc)))
        var totalEnc = p0Enc
        for (b in blobs) {
            val encSz = StreamCipher.encryptedPartSize(b.desc.size)
            parts.add(PartLayout(partId = b.partId, totalBytes = encSz, chunkCount = StreamCipher.transportChunkCount(encSz, bpc)))
            totalEnc += encSz
        }

        PreparedParcel(
            msgIdRaw = msgIdRaw, msgId = msgIdHex, createdAt = createdAt, manifest = manifest,
            manifestUtf8 = manifestUtf8, manifestPad = manifestPad, manifestSha256 = manifestSha,
            blobs = blobs, parts = parts, totalEnc = totalEnc,
        )
    } catch (t: Throwable) {
        for (b in blobs) KeysAndAuth.zeroBytes(b.blobKey32)
        throw t
    }
}

internal suspend fun SyncClient.pullAndVerifyManifest(
    msgIdRaw16: ByteArray,
    msgIdHex: String,
    p0Key32: ByteArray,
    p0Np7: ByteArray,
    p0Layout: PartLayout,
    opened: SealedHeaderOpenResult?,
    fetchChunk: suspend (txIdx: Int) -> ByteArray,
): Pair<Manifest, ByteArray> {
    if (p0Layout.totalBytes <= 0L ||
        p0Layout.totalBytes > ManifestCodec.MAX_ENCRYPTED_MANIFEST_BYTES.toLong() ||
        p0Layout.chunkCount < 1 ||
        p0Layout.chunkCount > ManifestCodec.MAX_MANIFEST_CHUNKS
    ) {
        throw SyncError(
            code = ErrorCode.ERR_MANIFEST_INVALID,
            rawMessage = "part_id=0 layout out of bounds (bytes=${p0Layout.totalBytes} chunks=${p0Layout.chunkCount})",
        )
    }

    val sc = StreamCipher(p0Key32, p0Np7, msgIdRaw16, 0)
    val paddedOut = ByteArrayOutputStream()
    var blkIdx = 0u
    var sawFinal = false
    var totalEncSeen = 0L
    try {
        for (tx in 0 until p0Layout.chunkCount) {
            if (sawFinal) {
                throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "extra transport chunks after final manifest block")
            }
            val chunkBytes = fetchChunk(tx)
            totalEncSeen += chunkBytes.size.toLong()
            if (totalEncSeen > p0Layout.totalBytes || totalEncSeen > ManifestCodec.MAX_ENCRYPTED_MANIFEST_BYTES.toLong()) {
                throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "part_id=0 stream exceeded manifest byte budget")
            }
            val (blocksDone, isFin) = decryptChunkBufferInto(
                sc = sc,
                chunkBytes = chunkBytes,
                startBlockIdx = blkIdx,
                totalBlocks = 0u,
                isLastTransportChunk = tx == p0Layout.chunkCount - 1,
                alreadySawFinal = sawFinal,
                sink = paddedOut,
            )
            blkIdx += blocksDone
            if (isFin) sawFinal = true
        }
    } finally {
        sc.zero()
    }

    if (!sawFinal || totalEncSeen != p0Layout.totalBytes) {
        throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "manifest stream missing final block or byte count mismatch")
    }

    val rawManifest = try {
        StreamCipher.unpadManifest(paddedOut.toByteArray())
    } catch (e: CryptoException) {
        throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "unpad manifest", rawCause = e)
    }
    val rawSha = KeysAndAuth.sha256(rawManifest)
    if (opened != null && !KeysAndAuth.constantTimeEquals(rawSha, opened.manifestSha256)) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "manifest SHA-256 does not match signed SealedHeader")
    }

    val manifest = ManifestCodec.parseManifest(rawManifest)
    if (manifest.msgId != msgIdHex) {
        throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "manifest msg_id mismatch")
    }
    if (opened != null) {
        if (manifest.sender.deviceId != opened.senderDeviceId) {
            throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "manifest sender.device_id does not match SealedHeader")
        }
        if (manifest.createdAt != opened.createdAt) {
            throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "manifest created_at does not match SealedHeader")
        }
    }
    return manifest to rawSha
}

internal fun ensureSafeRealDir(dir: File) {
    val p = dir.toPath()
    if (Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
        if (Files.isSymbolicLink(p) || !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
            throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "temp directory must be a real directory, not a symlink")
        }
    } else {
        try {
            Files.createDirectories(p)
        } catch (e: Exception) {
            throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "create temp directory", rawCause = e)
        }
    }
}

internal fun verifyExistingFileSha256(file: File, expectedSize: Long, expectedShaHex: String): Boolean {
    val p = file.toPath()
    if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(p) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
        return false
    }
    if (file.length() != expectedSize) return false
    val md = MessageDigest.getInstance("SHA-256")
    val buf = ByteArray(64 * 1024)
    FileInputStream(file).use { fis ->
        while (true) {
            val r = fis.read(buf)
            if (r < 0) break
            if (r > 0) md.update(buf, 0, r)
        }
    }
    return KeysAndAuth.toLowerHex(md.digest()) == expectedShaHex
}

internal fun atomicMoveWithRetry(src: File, dst: File) {
    val srcPath = src.toPath()
    val dstPath = dst.toPath()
    var lastErr: Exception? = null
    var delayMs = 10L
    for (attempt in 0 until 5) {
        try {
            Files.move(srcPath, dstPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            return
        } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
            try {
                Files.move(srcPath, dstPath, StandardCopyOption.REPLACE_EXISTING)
                return
            } catch (e: Exception) {
                lastErr = e
            }
        } catch (e: Exception) {
            lastErr = e
        }
        if (attempt < 4) {
            try {
                Thread.sleep(delayMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
            delayMs *= 2
        }
    }
    throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "atomic finalize verified blob", rawCause = lastErr)
}
