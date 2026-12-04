package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.crypto.StreamCipher
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.TransferEvent
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

// --- O(1)-Heap Chunk Streaming Engine ---

internal suspend fun SyncClient.uploadAllPipeParts(
    pipeId: String,
    senderToken: String,
    prep: PreparedParcel,
    p0Key: ByteArray,
    p0Np: ByteArray,
    blocksPerChunk: Int,
    onProgress: ((TransferEvent) -> Unit)?,
) {
    uploadAllParcelParts(DeliveryMode.PIPE, prep, p0Key, p0Np, blocksPerChunk, onProgress) { partId, txIdx, chunkBytes ->
        val path = "/v1/pipe/$pipeId/parts/$partId/chunks/$txIdx"
        var peerTimeoutRetries = 0
        val maxRetries = if (partId == 0 && txIdx == 0) 6 else 2
        while (true) {
            currentCoroutineContext().ensureActive()
            try {
                transport.doSignedWithSkewRetry(
                    method = "PUT",
                    pathAndQuery = path,
                    bodyBytes = null,
                    opts = RequestAuthOptions(
                        contentType = "application/octet-stream", roomToken = senderToken,
                        isStream = true, streamLength = chunkBytes.size.toLong(),
                        streamFactory = { ByteArrayInputStream(chunkBytes) },
                    ),
                )
                break
            } catch (se: SyncError) {
                if (se.code == ErrorCode.ERR_PIPE_PEER_TIMEOUT && peerTimeoutRetries < maxRetries) {
                    peerTimeoutRetries++
                    delay(50L)
                    continue
                }
                throw se
            }
        }
    }
}

internal suspend fun SyncClient.uploadAllParcelParts(
    mode: String,
    prep: PreparedParcel,
    p0Key: ByteArray,
    p0Np: ByteArray,
    blocksPerChunk: Int,
    onProgress: ((TransferEvent) -> Unit)?,
    putChunk: suspend (partId: Int, txIdx: Int, chunkBytes: ByteArray) -> Unit,
) {
    var totalSent = 0L
    val startedAtNs = System.nanoTime()

    fun emitProgress(partId: Int, partDone: Long, partTotal: Long) {
        onProgress ?: return
        val elapsedSec = ((System.nanoTime() - startedAtNs) / 1_000_000_000.0).coerceAtLeast(0.001)
        val bps = (totalSent / elapsedSec).toLong()
        onProgress(
            TransferEvent(
                stage = "transferring", direction = "send", mode = mode, msgId = prep.msgId,
                partId = partId, partsTotal = prep.parts.size, bytesDone = totalSent, bytesTotal = prep.totalEnc,
                partBytesDone = partDone, partBytesTotal = partTotal, speedBps = bps,
            )
        )
    }

    var p0Done = 0L
    val p0Total = prep.parts[0].totalBytes
    streamUploadPart(
        ByteArrayInputStream(prep.manifestPad), prep.manifestPad.size.toLong(),
        p0Key, p0Np, prep.msgIdRaw, 0, blocksPerChunk,
    ) { txIdx, chunk ->
        putChunk(0, txIdx, chunk)
        p0Done += chunk.size
        totalSent += chunk.size
        emitProgress(0, p0Done, p0Total)
    }

    for ((i, b) in prep.blobs.withIndex()) {
        val (encKey, np) = StreamCipher.deriveBlobPartKeys(prep.msgIdRaw, b.partId, b.blobKey32)
        try {
            val (stream, _) = b.input.openStream()
            val partTotal = prep.parts[i + 1].totalBytes
            var partDone = 0L
            stream.use { ins ->
                streamUploadPart(ins, b.desc.size, encKey, np, prep.msgIdRaw, b.partId, blocksPerChunk) { txIdx, chunk ->
                    putChunk(b.partId, txIdx, chunk)
                    partDone += chunk.size
                    totalSent += chunk.size
                    emitProgress(b.partId, partDone, partTotal)
                }
            }
        } finally {
            KeysAndAuth.zeroBytes(encKey, np)
        }
    }
}

internal suspend fun streamUploadPart(
    input: InputStream,
    plaintextSize: Long,
    encKey32: ByteArray,
    noncePrefix7: ByteArray,
    msgIdRaw16: ByteArray,
    partId: Int,
    blocksPerChunk: Int,
    putChunk: suspend (txIdx: Int, chunkBytes: ByteArray) -> Unit,
) {
    val sc = StreamCipher(encKey32, noncePrefix7, msgIdRaw16, partId)
    val totalBlocks = StreamCipher.totalBlocks(plaintextSize)
    val ptBuf = ByteArray(StreamCipher.CHUNK_PLAINTEXT_MAX)
    val chunkOut = ByteArrayOutputStream(blocksPerChunk * StreamCipher.CHUNK_CIPHERTEXT_MAX)
    try {
        var blockIdx = 0u
        var txIdx = 0
        while (blockIdx < totalBlocks) {
            currentCoroutineContext().ensureActive()
            val isFinal = blockIdx == totalBlocks - 1u
            val wantPt = if (isFinal) {
                if (plaintextSize == 0L) 0 else (((plaintextSize - 1L) % StreamCipher.CHUNK_PLAINTEXT_MAX) + 1L).toInt()
            } else {
                StreamCipher.CHUNK_PLAINTEXT_MAX
            }
            val ptSlice = if (wantPt > 0) {
                withContext(Dispatchers.IO) {
                    readExactOrThrow(input, ptBuf, wantPt)
                }
                ptBuf.copyOfRange(0, wantPt)
            } else {
                ByteArray(0)
            }
            val ct = try {
                sc.sealBlockAt(blockIdx, isFinal, ptSlice)
            } finally {
                KeysAndAuth.zeroBytes(ptSlice)
            }
            chunkOut.write(ct)
            blockIdx++
            val atBoundary = ((blockIdx.toLong() % blocksPerChunk.toLong()) == 0L) || (blockIdx == totalBlocks)
            if (atBoundary) {
                val bytes = chunkOut.toByteArray()
                chunkOut.reset()
                putChunk(txIdx, bytes)
                txIdx++
            }
        }
    } finally {
        KeysAndAuth.zeroBytes(ptBuf)
        sc.zero()
    }
}

private fun readExactOrThrow(input: InputStream, buf: ByteArray, want: Int) {
    var off = 0
    while (off < want) {
        val r = input.read(buf, off, want - off)
        if (r < 0) {
            throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "unexpected EOF while reading blob plaintext")
        }
        off += r
    }
}

internal suspend fun SyncClient.streamPipeChunk(
    pipeId: String,
    recvToken: String,
    partId: Int,
    txIdx: Int,
    onSlice: (ByteArray, Int) -> Unit,
): Long {
    val path = "/v1/pipe/$pipeId/parts/$partId/chunks/$txIdx"
    var peerTimeoutRetries = 0
    val maxRetries = if (partId == 0 && txIdx == 0) 6 else 2
    while (true) {
        currentCoroutineContext().ensureActive()
        try {
            return transport.withSignedStream(
                method = "GET",
                pathAndQuery = path,
                opts = RequestAuthOptions(roomToken = recvToken),
            ) { resp ->
                drainResponseStream(resp, onSlice)
            }
        } catch (se: SyncError) {
            if (se.code == ErrorCode.ERR_PIPE_PEER_TIMEOUT && peerTimeoutRetries < maxRetries) {
                peerTimeoutRetries++
                delay(50L)
                continue
            }
            throw se
        }
    }
}

internal suspend fun SyncClient.drainResponseStream(
    response: okhttp3.Response,
    onSlice: (ByteArray, Int) -> Unit,
): Long = response.use { resp ->
    withContext(Dispatchers.IO) {
        val ins = resp.body?.byteStream() ?: return@withContext 0L
        val buf = ByteArray(32 * 1024)
        var total = 0L
        try {
            while (true) {
                currentCoroutineContext().ensureActive()
                val n = ins.read(buf)
                if (n < 0) break
                if (n > 0) {
                    onSlice(buf, n)
                    total += n.toLong()
                }
            }
            total
        } catch (se: SyncError) {
            throw se
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            throw transport.classifyIoException(t)
        }
    }
}

/**
 * Decrypts a single transport chunk buffer with strict `ST-P0-2` guards.
 */
internal fun decryptChunkBufferInto(
    sc: StreamCipher,
    chunkBytes: ByteArray,
    startBlockIdx: UInt,
    totalBlocks: UInt,
    isLastTransportChunk: Boolean,
    alreadySawFinal: Boolean,
    sink: OutputStream,
): Pair<UInt, Boolean> {
    if (chunkBytes.isEmpty()) {
        throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "empty transport chunk")
    }
    if (alreadySawFinal) {
        throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "unexpected ciphertext after authenticated final block")
    }

    var off = 0
    var blk = startBlockIdx
    var blocksDone = 0u
    var sawFinal = false

    while (off < chunkBytes.size) {
        if (sawFinal) {
            throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "trailing bytes after final STREAM block")
        }
        if (totalBlocks > 0u && blk >= totalBlocks) {
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "stream block count exceeded signed manifest blob size")
        }
        val rem = chunkBytes.size - off
        val take = minOf(StreamCipher.CHUNK_CIPHERTEXT_MAX, rem)
        if (blk == UInt.MAX_VALUE && off + take < chunkBytes.size) {
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "stream block index overflow")
        }

        val isFinal = when {
            totalBlocks > 0u -> blk == totalBlocks - 1u
            isLastTransportChunk && (off + take == chunkBytes.size) -> true
            else -> false
        }

        val ctSlice = chunkBytes.copyOfRange(off, off + take)
        val pt = try {
            sc.openBlockAt(blk, isFinal, ctSlice)
        } catch (e: CryptoException) {
            throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt stream block", rawCause = e)
        }
        try {
            if (pt.isNotEmpty()) {
                sink.write(pt)
            }
        } catch (e: Exception) {
            throw SyncError(ErrorCode.ERR_STORAGE_IO, rawMessage = "write decrypted block", rawCause = e)
        } finally {
            KeysAndAuth.zeroBytes(pt)
        }

        if (isFinal) {
            sawFinal = true
        }
        off += take
        blk++
        blocksDone++
    }
    return blocksDone to sawFinal
}

internal class RollingBlockDecryptor(
    private val sc: StreamCipher,
    private val totalBlocks: UInt,
    initialBlockIdx: UInt,
    private val sink: OutputStream,
) {
    private val blockAccum = ByteArray(StreamCipher.CHUNK_CIPHERTEXT_MAX)
    private var accumLen = 0
    var blkIdx: UInt = initialBlockIdx
        private set
    var sawFinal: Boolean = false
        private set

    fun ensureNotFinalBeforeChunk() {
        if (sawFinal) {
            throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "extra transport chunks after final STREAM block")
        }
    }

    fun feedSlice(slice: ByteArray, len: Int) {
        var srcOff = 0
        while (srcOff < len) {
            if (sawFinal || accumLen >= StreamCipher.CHUNK_CIPHERTEXT_MAX) {
                throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "trailing bytes after final STREAM block")
            }
            val copyN = minOf(StreamCipher.CHUNK_CIPHERTEXT_MAX - accumLen, len - srcOff)
            System.arraycopy(slice, srcOff, blockAccum, accumLen, copyN)
            accumLen += copyN
            srcOff += copyN

            // If we have a full 65,552B block AND this is NOT the final block, decrypt immediately in O(1) RAM!
            if (accumLen == StreamCipher.CHUNK_CIPHERTEXT_MAX && blkIdx < totalBlocks - 1u) {
                val pt = try {
                    sc.openBlockAt(blkIdx, isFinal = false, ciphertext = blockAccum)
                } catch (e: CryptoException) {
                    throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt stream block", rawCause = e)
                }
                try {
                    sink.write(pt)
                } finally {
                    KeysAndAuth.zeroBytes(pt)
                }
                blkIdx++
                accumLen = 0
            }
        }
    }

    fun finishTransportChunk() {
        if (accumLen > 0) {
            if (blkIdx != totalBlocks - 1u) {
                throw SyncError(ErrorCode.ERR_STREAM_TRUNCATED, rawMessage = "truncated non-final transport chunk")
            }
            val ctFinal = blockAccum.copyOfRange(0, accumLen)
            val pt = try {
                sc.openBlockAt(blkIdx, isFinal = true, ciphertext = ctFinal)
            } catch (e: CryptoException) {
                throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt final stream block", rawCause = e)
            }
            try {
                if (pt.isNotEmpty()) sink.write(pt)
            } finally {
                KeysAndAuth.zeroBytes(pt)
            }
            blkIdx++
            accumLen = 0
            sawFinal = true
        }
    }
}
