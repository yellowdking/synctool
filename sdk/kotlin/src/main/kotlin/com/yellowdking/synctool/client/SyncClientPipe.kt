package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.Crockford
import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.Handshake
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.crypto.SealedHeader
import com.yellowdking.synctool.crypto.SealedHeaderOpenResult
import com.yellowdking.synctool.envelope.DirectRoomInitPayload
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.PairOffer
import com.yellowdking.synctool.envelope.ParcelInput
import com.yellowdking.synctool.envelope.PartLayout
import com.yellowdking.synctool.envelope.PipeAckPayload
import com.yellowdking.synctool.envelope.PipeStartPayload
import com.yellowdking.synctool.envelope.ReceivedParcel
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.SyncUri
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import kotlinx.serialization.json.JsonPrimitive

// --- Mode A Live Pipe Send & Receive ---

internal suspend fun SyncClient.startOneShotSendInternal(
    st: SyncClient.InitializedState,
    parcel: ParcelInput,
    options: PairOptions,
): SendResult {
    val caps = capabilities()
    val blocksPerChunk = caps.streaming.blocksPerChunk.takeIf { it > 0 } ?: 16
    val prep = prepareParcel(st, parcel, blocksPerChunk)
    try {
        val sess = runInitiatorHandshake(st, Handshake.PURPOSE_ONESHOT, options)
        val (p0Key, p0Np) = Handshake.deriveOneshotPart0Keys(sess.hs.sessionKey, prep.msgIdRaw)
        val (ctrlKey, ctrlNp) = Handshake.derivePipeCtrlKeys(sess.hs.th, sess.hs.sessionKey)
        try {
            val startCmd = ManifestCodec.json.encodeToString(
                PipeStartPayload.serializer(),
                PipeStartPayload(
                    msgId = prep.msgId,
                    blocksPerChunk = blocksPerChunk,
                    parts = prep.parts,
                ),
            ).toByteArray(StandardCharsets.UTF_8)
            val startCt = Handshake.sealPipeCtrl(ctrlKey, ctrlNp, sess.hs.th, 0L, startCmd)
            val ctrlFrame = ManifestCodec.json.encodeToString(
                PipeCtrlWire.serializer(),
                PipeCtrlWire(ctrlSeq = 0L, ct = KeysAndAuth.b64uEncode(startCt)),
            ).toByteArray(StandardCharsets.UTF_8)
            sess.lastSeq = postRoomMessage(sess.roomId, sess.token, "control", ctrlFrame)

            try {
                uploadAllPipeParts(sess.pipeId, sess.token, prep, p0Key, p0Np, blocksPerChunk, options.onProgress)
            } catch (t: Throwable) {
                closeRoomBestEffort(sess.roomId, sess.token, "cancelled")
                throw t
            }

            val (ackWire, _) = waitForPeerRoomMessage(sess.roomId, sess.token, "receiver", sess.lastSeq)
            verifyOneshotPipeAck(sess, ctrlKey, ctrlNp, ackWire, prep.msgId)
            closeRoomBestEffort(sess.roomId, sess.token, "completed")
            return SendResult(
                mode = DeliveryMode.PIPE,
                msgId = prep.msgId,
                roomId = sess.roomId,
                totalBytes = prep.totalEnc,
            )
        } finally {
            KeysAndAuth.zeroBytes(p0Key, p0Np, ctrlKey, ctrlNp)
            sess.hs.zero()
        }
    } finally {
        prep.zero()
    }
}

internal suspend fun SyncClient.receiveFromRoomInternal(
    st: SyncClient.InitializedState,
    pairInput: String,
    options: ReceiveOptions,
    handler: (suspend (ReceivedParcel) -> Unit)?,
): ReceivedParcel {
    val (roomId, oob) = parseRoomInput(pairInput)
    try {
        val (joined, rawM1) = joinAndReadRawM1(roomId)
        val probe = try {
            ManifestCodec.json.decodeFromString(
                RoomM1Probe.serializer(),
                String(rawM1, StandardCharsets.UTF_8),
            )
        } catch (_: Exception) {
            closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid room M1 frame")
        }
        if (probe.protoV > 1) {
            closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
            throw SyncError(
                code = ErrorCode.ERR_UNSUPPORTED_VERSION,
                rawMessage = "unsupported room M1 proto_v ${probe.protoV}",
                rawDetails = mapOf(
                    "proto_v" to JsonPrimitive(probe.protoV),
                    "supported_proto_v" to JsonPrimitive(1),
                ),
            )
        }
        if (probe.protoV != 1) {
            closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid room M1 proto_v")
        }

        if (probe.mode == Handshake.MODE_DIRECT && probe.purpose == Handshake.PURPOSE_DIRECT) {
            val initPayload = try {
                ManifestCodec.json.decodeFromString(
                    DirectRoomInitPayload.serializer(),
                    String(rawM1, StandardCharsets.UTF_8),
                )
            } catch (_: Exception) {
                closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid direct M1 payload")
            }
            return receiveDirectJoined(st, joined, initPayload, options, handler)
        }

        val m1 = try {
            ManifestCodec.json.decodeFromString(
                HsM1Wire.serializer(),
                String(rawM1, StandardCharsets.UTF_8),
            )
        } catch (_: Exception) {
            closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid handshake M1")
        }
        if (m1.purpose != Handshake.PURPOSE_ONESHOT) {
            closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
            throw SyncError(ErrorCode.ERR_INVALID_STATE, rawMessage = "unexpected room purpose for receive")
        }
        return receiveOneShotJoined(st, joined, m1, oob, options, handler)
    } finally {
        KeysAndAuth.zeroBytes(oob)
    }
}

internal suspend fun SyncClient.verifyOneshotPipeAck(
    sess: ActiveRoomSession,
    ctrlKey32: ByteArray,
    ctrlNp7: ByteArray,
    ackWire: RoomMessageWire,
    expectedMsgId: String,
) {
    val cw = try {
        val raw = KeysAndAuth.b64uDecode(ackWire.msgB64)
        ManifestCodec.json.decodeFromString(PipeCtrlWire.serializer(), String(raw, StandardCharsets.UTF_8))
    } catch (_: Exception) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode pipe_ack")
    }
    val ctBytes = try {
        KeysAndAuth.b64uDecode(cw.ct)
    } catch (_: Exception) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode pipe_ack ct")
    }
    val ptAck = try {
        Handshake.openPipeCtrlVerified(
            ctrlKey32, ctrlNp7, sess.hs.th, cw.ctrlSeq,
            fromInitiator = false, lastSeenSeq = -1L, ciphertext = ctBytes,
        )
    } catch (e: CryptoException) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt pipe_ack", rawCause = e)
    }
    val ack = try {
        ManifestCodec.json.decodeFromString(PipeAckPayload.serializer(), String(ptAck, StandardCharsets.UTF_8))
    } catch (_: Exception) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "parse pipe_ack JSON")
    }
    if (ack.op != "pipe_ack" || ack.msgId != expectedMsgId) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "invalid pipe_ack payload")
    }
}

internal suspend fun SyncClient.receiveOneShotJoined(
    st: SyncClient.InitializedState,
    joined: RoomJoinResp,
    m1: HsM1Wire,
    oob: ByteArray,
    options: ReceiveOptions,
    handler: (suspend (ReceivedParcel) -> Unit)?,
): ReceivedParcel {
    // ST-P0-1: runResponderHandshake enforces upfront non-null onSASConfirm before M2 and invokes onSASConfirm immediately after M4!
    val sess = runResponderHandshake(joined, m1, oob, options.onSASDisplay, options.onSASConfirm)
    val (ctrlKey, ctrlNp) = Handshake.derivePipeCtrlKeys(sess.hs.th, sess.hs.sessionKey)
    try {
        val (startWire, nextSeq) = waitForPeerRoomMessage(sess.roomId, sess.token, "sender", sess.lastSeq)
        sess.lastSeq = nextSeq

        val cw = try {
            val raw = KeysAndAuth.b64uDecode(startWire.msgB64)
            ManifestCodec.json.decodeFromString(PipeCtrlWire.serializer(), String(raw, StandardCharsets.UTF_8))
        } catch (_: Exception) {
            closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode pipe_start")
        }
        val ctBytes = try {
            KeysAndAuth.b64uDecode(cw.ct)
        } catch (_: Exception) {
            closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode pipe_start ct")
        }
        val ptStart = try {
            Handshake.openPipeCtrlVerified(
                ctrlKey, ctrlNp, sess.hs.th, cw.ctrlSeq,
                fromInitiator = true, lastSeenSeq = -1L, ciphertext = ctBytes,
            )
        } catch (e: CryptoException) {
            closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt pipe_start", rawCause = e)
        }
        val startCmd = try {
            ManifestCodec.json.decodeFromString(PipeStartPayload.serializer(), String(ptStart, StandardCharsets.UTF_8))
        } catch (_: Exception) {
            closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
            throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "parse pipe_start JSON")
        }
        if (startCmd.op != "pipe_start" || !KeysAndAuth.isLowerHex(startCmd.msgId, 32) || startCmd.blocksPerChunk <= 0) {
            closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "invalid pipe_start payload")
        }

        val msgIdRaw = KeysAndAuth.fromHex(startCmd.msgId)
        val (p0Key, p0Np) = Handshake.deriveOneshotPart0Keys(sess.hs.sessionKey, msgIdRaw)
        try {
            val parcel = try {
                downloadAndDeliverPipeParcel(
                    st, sess.pipeId, sess.token, msgIdRaw, startCmd.msgId,
                    p0Key, p0Np, opened = null, parts = startCmd.parts,
                    blocksPerChunk = startCmd.blocksPerChunk, options = options, handler = handler,
                )
            } catch (t: Throwable) {
                closeRoomBestEffort(sess.roomId, sess.token, "cancelled")
                throw t
            }

            val ackCmd = ManifestCodec.json.encodeToString(PipeAckPayload.serializer(), PipeAckPayload(msgId = startCmd.msgId))
                .toByteArray(StandardCharsets.UTF_8)
            val ackCt = Handshake.sealPipeCtrl(ctrlKey, ctrlNp, sess.hs.th, 1L, ackCmd)
            val ackFrame = ManifestCodec.json.encodeToString(
                PipeCtrlWire.serializer(),
                PipeCtrlWire(ctrlSeq = 1L, ct = KeysAndAuth.b64uEncode(ackCt)),
            ).toByteArray(StandardCharsets.UTF_8)
            postRoomMessage(sess.roomId, sess.token, "control", ackFrame)
            return parcel
        } finally {
            KeysAndAuth.zeroBytes(p0Key, p0Np)
        }
    } finally {
        KeysAndAuth.zeroBytes(ctrlKey, ctrlNp)
        sess.hs.zero()
    }
}

internal suspend fun SyncClient.receiveDirectJoined(
    st: SyncClient.InitializedState,
    joined: RoomJoinResp,
    initPayload: DirectRoomInitPayload,
    options: ReceiveOptions,
    handler: (suspend (ReceivedParcel) -> Unit)?,
): ReceivedParcel {
    val roomId = joined.roomId
    val token = joined.receiverToken
    if (initPayload.blocksPerChunk <= 0) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "invalid direct blocks_per_chunk")
    }
    val hdrBytes = try {
        KeysAndAuth.b64uDecode(initPayload.sealedHeader)
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid sealed_header base64url")
    }
    if (hdrBytes.size != SealedHeader.SEALED_HEADER_SIZE) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid sealed_header length")
    }

    val opened = try {
        openAndVerifySealedHeader(st, hdrBytes)
    } catch (t: Throwable) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw t
    }

    var claimed = false
    try {
        claimInFlightMsgId(opened.msgId)
        claimed = true
        if (keyStore.hasSeenMsgId(opened.msgId)) {
            throw SyncError(
                code = ErrorCode.ERR_MSG_REPLAY_DETECTED,
                rawMessage = "msg_id already processed (replay rejected)",
                rawDetails = mapOf("msg_id" to JsonPrimitive(opened.msgId)),
            )
        }
        val parcel = try {
            downloadAndDeliverPipeParcel(
                st, joined.pipeId, token, opened.msgIdRaw, opened.msgId,
                opened.part0Key, opened.part0NoncePrefix, opened, initPayload.parts,
                blocksPerChunk = initPayload.blocksPerChunk, options = options, handler = handler,
            )
        } catch (se: SyncError) {
            val reason = if (se.isSecurityAlert || se.isAuthError) "verify_failed" else "cancelled"
            closeRoomBestEffort(roomId, token, reason)
            throw se
        } catch (t: Throwable) {
            closeRoomBestEffort(roomId, token, "cancelled")
            throw t
        }

        keyStore.markSeenMsgId(opened.msgId, opened.createdAt, System.currentTimeMillis() / 1000L)
        val ackMac = SealedHeader.computeDirectAckMac(opened.part0Key, opened.msgIdRaw)
        val ackBytes = ManifestCodec.json.encodeToString(
            PipeAckPayload.serializer(),
            PipeAckPayload(msgId = opened.msgId, ackMac = KeysAndAuth.b64uEncode(ackMac)),
        ).toByteArray(StandardCharsets.UTF_8)
        KeysAndAuth.zeroBytes(ackMac)
        postRoomMessage(roomId, token, "control", ackBytes)
        return parcel
    } finally {
        if (claimed) releaseInFlightMsgId(opened.msgId)
        opened.zero()
    }
}

internal suspend fun SyncClient.sendDirectViaPipe(
    prep: PreparedParcel,
    sealedB64: String,
    p0Key: ByteArray,
    p0Np: ByteArray,
    blocksPerChunk: Int,
    options: SendOptions,
): SendResult {
    val roomId = Crockford.generateRoomId()
    val m1Bytes = ManifestCodec.json.encodeToString(
        DirectRoomInitPayload.serializer(),
        DirectRoomInitPayload(sealedHeader = sealedB64, blocksPerChunk = blocksPerChunk, parts = prep.parts),
    ).toByteArray(StandardCharsets.UTF_8)

    val created = createRoom(roomId, options.ttlSec, m1Bytes)
    val offer = PairOffer(
        version = 1,
        roomId = roomId,
        mode = Handshake.MODE_DIRECT,
        purpose = Handshake.PURPOSE_DIRECT,
        endpoint = if (options.includeRelay) transport.profile.endpoint else "",
        spkiPins = if (options.includeRelay) transport.profile.resolvedPins else emptyList(),
        expiresAt = created.expiresAt,
        accessKey = if (options.includeRelay) transport.profile.accessKey else "",
    )
    val pairUri = try {
        SyncUri.formatPairUri(offer)
    } catch (t: Throwable) {
        closeRoomBestEffort(roomId, created.senderToken, "cancelled")
        throw t
    }
    val dispCode = Crockford.formatRoomId(roomId)
    try {
        options.onOfferReady?.invoke(
            OfferReadyInfo(
                roomId = roomId, displayCode = dispCode, mode = Handshake.MODE_DIRECT,
                purpose = Handshake.PURPOSE_DIRECT, pairUri = pairUri, expiresAt = created.expiresAt,
            )
        )
    } catch (t: Throwable) {
        closeRoomBestEffort(roomId, created.senderToken, "cancelled")
        throw t
    }

    try {
        uploadAllPipeParts(created.pipeId, created.senderToken, prep, p0Key, p0Np, blocksPerChunk, options.onProgress)
    } catch (t: Throwable) {
        closeRoomBestEffort(roomId, created.senderToken, "cancelled")
        throw t
    }

    val (ackWire, _) = waitForPeerRoomMessage(roomId, created.senderToken, "receiver", created.seq)
    val ack = try {
        val raw = KeysAndAuth.b64uDecode(ackWire.msgB64)
        ManifestCodec.json.decodeFromString(PipeAckPayload.serializer(), String(raw, StandardCharsets.UTF_8))
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode direct pipe_ack")
    }
    if (ack.op != "pipe_ack" || ack.msgId != prep.msgId || ack.ackMac.isNullOrEmpty()) {
        closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid direct pipe_ack payload")
    }
    val macBytes = try {
        KeysAndAuth.b64uDecode(ack.ackMac)
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid direct pipe_ack mac encoding")
    }
    try {
        SealedHeader.verifyDirectAckMac(p0Key, prep.msgIdRaw, macBytes)
    } catch (_: CryptoException) {
        closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "direct pipe_ack MAC verification failed")
    }
    closeRoomBestEffort(roomId, created.senderToken, "completed")
    return SendResult(mode = DeliveryMode.PIPE, msgId = prep.msgId, roomId = roomId, totalBytes = prep.totalEnc)
}

internal suspend fun SyncClient.downloadAndDeliverPipeParcel(
    st: SyncClient.InitializedState,
    pipeId: String,
    recvToken: String,
    msgIdRaw16: ByteArray,
    msgIdHex: String,
    p0Key32: ByteArray,
    p0Np7: ByteArray,
    opened: SealedHeaderOpenResult?,
    parts: List<PartLayout>,
    blocksPerChunk: Int,
    options: ReceiveOptions,
    handler: (suspend (ReceivedParcel) -> Unit)?,
): ReceivedParcel {
    val partMap = parts.associateBy { it.partId }
    if (parts.size != partMap.size) {
        throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "duplicate part_id in pipe parts")
    }
    val totalBytes = parts.sumOf { it.totalBytes }
    val p0Layout = partMap[0]
        ?: throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "missing part_id=0 layout")
    if (p0Layout.chunkCount <= 0) {
        throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "invalid part_id=0 chunk_count")
    }

    suspend fun getPipeChunkBytes(txIdx: Int): ByteArray {
        val out = ByteArrayOutputStream()
        streamPipeChunk(pipeId, recvToken, 0, txIdx) { buf, len ->
            out.write(buf, 0, len)
        }
        return out.toByteArray()
    }

    val (manifest, _) = pullAndVerifyManifest(
        msgIdRaw16, msgIdHex, p0Key32, p0Np7, p0Layout, opened, ::getPipeChunkBytes,
    )

    if (parts.size != 1 + manifest.blobs.size || partMap.size != 1 + manifest.blobs.size) {
        throw SyncError(
            code = ErrorCode.ERR_MANIFEST_INVALID,
            rawMessage = "pipe parts count (${parts.size}) does not match 1 + manifest.blobs.size (${1 + manifest.blobs.size})",
        )
    }

    if (!options.appId.isNullOrEmpty() && manifest.appId != options.appId) {
        throw SyncError(
            code = ErrorCode.ERR_MANIFEST_INVALID,
            rawMessage = "parcel app_id ${manifest.appId} does not match expected ${options.appId}",
        )
    }

    val receivedBlobs = pullAndVerifyBlobs(
        st = st, itemId = "", expiresAt = 0L, msgIdRaw16 = msgIdRaw16, manifest = manifest,
        partMap = partMap, totalBytes = totalBytes, initialDoneBytes = p0Layout.totalBytes,
        mode = DeliveryMode.PIPE,
        blocksPerChunk = blocksPerChunk,
        streamChunkToSink = { partId, txIdx, sink -> streamPipeChunk(pipeId, recvToken, partId, txIdx, sink) },
        onProgress = options.onProgress,
    )

    val parcel = ReceivedParcel(manifest = manifest, blobs = receivedBlobs)
    handler?.invoke(parcel)
    return parcel
}
