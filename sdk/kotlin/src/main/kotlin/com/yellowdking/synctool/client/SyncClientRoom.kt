package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.Crockford
import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.SyncUri
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull

// --- Room Signaling, Polling & Events ---

internal suspend fun SyncClient.createRoom(
    roomId: String,
    ttlSec: Int,
    initialMsg: ByteArray?,
): RoomCreateResp {
    val effectiveTtl = if (ttlSec <= 0) 300 else ttlSec
    val reqBytes = ManifestCodec.json.encodeToString(
        RoomCreateReq.serializer(),
        RoomCreateReq(
            roomId = roomId,
            ttlSec = effectiveTtl,
            initialMsgB64 = initialMsg?.takeIf { it.isNotEmpty() }?.let { KeysAndAuth.b64uEncode(it) },
        ),
    ).toByteArray(StandardCharsets.UTF_8)

    val resp = transport.doControl("POST", "/v1/rooms", reqBytes)
    return ManifestCodec.json.decodeFromString(
        RoomCreateResp.serializer(),
        String(resp.body, StandardCharsets.UTF_8),
    )
}

internal suspend fun SyncClient.joinRoom(roomId: String): RoomJoinResp {
    val resp = transport.doControl(
        method = "POST",
        pathAndQuery = "/v1/rooms/$roomId/join",
        jsonBodyBytes = "{}".toByteArray(StandardCharsets.UTF_8),
    )
    return ManifestCodec.json.decodeFromString(
        RoomJoinResp.serializer(),
        String(resp.body, StandardCharsets.UTF_8),
    )
}

internal suspend fun SyncClient.postRoomMessage(
    roomId: String,
    roomToken: String,
    kind: String,
    payload: ByteArray,
): Int {
    val reqBytes = ManifestCodec.json.encodeToString(
        RoomPostMsgReq.serializer(),
        RoomPostMsgReq(
            kind = kind,
            msgB64 = KeysAndAuth.b64uEncode(payload),
        ),
    ).toByteArray(StandardCharsets.UTF_8)

    val resp = transport.doControl(
        method = "POST",
        pathAndQuery = "/v1/rooms/$roomId/messages",
        jsonBodyBytes = reqBytes,
        opts = RequestAuthOptions(roomToken = roomToken),
    )
    return runCatching {
        ManifestCodec.json.decodeFromString(
            RoomPostMsgResp.serializer(),
            String(resp.body, StandardCharsets.UTF_8),
        ).seq
    }.getOrDefault(0)
}

internal suspend fun SyncClient.closeRoomBestEffort(roomId: String, roomToken: String, reason: String) {
    if (roomId.isEmpty() || roomToken.isEmpty()) return
    withContext(NonCancellable) {
        withTimeoutOrNull(5_000L) {
            runCatching {
                val reqBytes = ManifestCodec.json.encodeToString(
                    RoomCloseReq.serializer(),
                    RoomCloseReq(reason = reason),
                ).toByteArray(StandardCharsets.UTF_8)
                transport.doControl(
                    method = "POST",
                    pathAndQuery = "/v1/rooms/$roomId/close",
                    jsonBodyBytes = reqBytes,
                    opts = RequestAuthOptions(roomToken = roomToken),
                )
            }
        }
    }
}

internal suspend fun SyncClient.waitForPeerRoomMessage(
    roomId: String,
    roomToken: String,
    expectedFrom: String,
    sinceSeq: Int,
): Pair<RoomMessageWire, Int> {
    var curSince = sinceSeq
    var usePoll = false
    var backoffMs = 250L

    while (true) {
        currentCoroutineContext().ensureActive()
        if (!usePoll) {
            val path = "/v1/rooms/$roomId/events?since=$curSince&mode=sse"
            val streamStartMs = System.currentTimeMillis()
            var found: RoomMessageWire? = null
            var terminalErr: SyncError? = null
            var gotReconnect = false

            try {
                transport.withSignedStream(
                    method = "GET",
                    pathAndQuery = path,
                    opts = RequestAuthOptions(roomToken = roomToken, acceptSse = true),
                ) { httpResp ->
                    transport.consumeSseStream(httpResp) { ev ->
                        when (ev.event) {
                            "message" -> {
                                val m = runCatching {
                                    ManifestCodec.json.decodeFromString(RoomMessageWire.serializer(), ev.data)
                                }.getOrNull() ?: return@consumeSseStream
                                if (m.seq > curSince) curSince = m.seq
                                if (m.from == expectedFrom) {
                                    found = m
                                    throw StopSseException
                                }
                            }
                            "burned" -> {
                                terminalErr = SyncError(ErrorCode.ERR_ROOM_BURNED, httpStatus = 410, rawMessage = "room burned by peer")
                                throw StopSseException
                            }
                            "closed" -> {
                                terminalErr = SyncError(ErrorCode.ERR_NOT_FOUND, httpStatus = 404, rawMessage = "room closed by peer")
                                throw StopSseException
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
                if (se.isAuthError || se.isSecurityAlert || se.isVersionMismatch ||
                    se.code == ErrorCode.ERR_ROOM_BURNED || se.code == ErrorCode.ERR_NOT_FOUND || !se.retryable
                ) {
                    throw se
                }
                usePoll = true
                delayWithRetryAfter(se, backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(5_000L)
                continue
            }

            found?.let { return it to curSince }
            terminalErr?.let { throw it }

            if (gotReconnect) {
                backoffMs = 250L
                continue
            }
            if (System.currentTimeMillis() - streamStartMs < 1_000L) {
                usePoll = true
                delay(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(5_000L)
            }
            continue
        }

        // Long-Poll fallback
        val pollPath = "/v1/rooms/$roomId/events?since=$curSince&mode=poll&wait_sec=20"
        val resp = try {
            transport.doControl("GET", pollPath, opts = RequestAuthOptions(roomToken = roomToken))
        } catch (ce: CancellationException) {
            throw ce
        } catch (se: SyncError) {
            if (se.isAuthError || se.isSecurityAlert || se.isVersionMismatch ||
                se.code == ErrorCode.ERR_ROOM_BURNED || se.code == ErrorCode.ERR_NOT_FOUND || !se.retryable
            ) {
                throw se
            }
            delayWithRetryAfter(se, backoffMs)
            backoffMs = (backoffMs * 2).coerceAtMost(5_000L)
            continue
        }

        backoffMs = 250L
        val pr = try {
            ManifestCodec.json.decodeFromString(
                RoomPollResp.serializer(),
                String(resp.body, StandardCharsets.UTF_8),
            )
        } catch (e: Exception) {
            throw SyncError(ErrorCode.ERR_BAD_REQUEST, httpStatus = resp.statusCode, rawMessage = "decode room poll", rawCause = e)
        }

        for (m in pr.messages) {
            if (m.seq > curSince) curSince = m.seq
            if (m.from == expectedFrom) {
                return m to curSince
            }
        }
        if (pr.state == "burned") {
            throw SyncError(ErrorCode.ERR_ROOM_BURNED, httpStatus = 410, rawMessage = "room burned: ${pr.reason}")
        }
        if (pr.state == "closed") {
            throw SyncError(ErrorCode.ERR_NOT_FOUND, httpStatus = 404, rawMessage = "room closed: ${pr.reason}")
        }
    }
}

internal suspend fun delayWithRetryAfter(se: SyncError, defaultMs: Long) {
    val retrySec = (se.details?.get("retry_after_sec") as? JsonPrimitive)?.longOrNull
    val waitMs = if (retrySec != null && retrySec > 0L) {
        (retrySec * 1000L).coerceAtMost(15_000L)
    } else {
        defaultMs
    }
    delay(waitMs)
}

internal fun parseRoomInput(pairInput: String): Pair<String, ByteArray> {
    val trimmed = pairInput.trim()
    if (trimmed.lowercase().startsWith("synctool://")) {
        val offer = SyncUri.parsePairUri(trimmed)
        return offer.roomId to offer.oobSecret
    }
    val roomId = try {
        Crockford.normalizeRoomId(trimmed)
    } catch (_: CryptoException) {
        throw SyncError(ErrorCode.ERR_URI_INVALID, rawMessage = "invalid pair URI or 8-char room code")
    }
    return roomId to ByteArray(0)
}

internal suspend fun SyncClient.joinAndReadRawM1(roomId: String): Pair<RoomJoinResp, ByteArray> {
    var joined = joinRoom(roomId)
    if (joined.messages.isEmpty()) {
        val (m1Wire, nextSeq) = waitForPeerRoomMessage(roomId, joined.receiverToken, "sender", joined.seq)
        joined = joined.copy(seq = nextSeq, messages = listOf(m1Wire))
    }
    val rawM1 = try {
        KeysAndAuth.b64uDecode(joined.messages[0].msgB64)
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "decode M1 base64url")
    }
    return joined to rawM1
}

internal suspend fun SyncClient.joinAndReadM1(roomId: String): Pair<RoomJoinResp, HsM1Wire> {
    val (joined, rawM1) = joinAndReadRawM1(roomId)
    val m1 = try {
        ManifestCodec.json.decodeFromString(HsM1Wire.serializer(), String(rawM1, StandardCharsets.UTF_8))
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M1 json")
    }
    if (m1.protoV > 1) {
        closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
        throw SyncError(
            code = ErrorCode.ERR_UNSUPPORTED_VERSION,
            rawMessage = "unsupported M1 proto_v ${m1.protoV}",
            rawDetails = mapOf("proto_v" to JsonPrimitive(m1.protoV), "supported_proto_v" to JsonPrimitive(1)),
        )
    }
    if (m1.protoV != 1) {
        closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M1 proto_v")
    }
    return joined to m1
}

// --- Deposit Token Helpers ---

internal suspend fun SyncClient.deleteRelayDepositTokenStrict(
    st: SyncClient.InitializedState,
    tokenId: String,
) {
    if (tokenId.isEmpty()) return
    try {
        transport.doControl(
            method = "DELETE",
            pathAndQuery = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/deposit-tokens/$tokenId",
            opts = mailboxAuthOpts(st),
        )
    } catch (se: SyncError) {
        if (se.code != ErrorCode.ERR_NOT_FOUND && se.code != ErrorCode.ERR_SPOOL_DISABLED) {
            throw se
        }
    }
}

internal suspend fun SyncClient.registerPeerDepositToken(
    st: SyncClient.InitializedState,
): Triple<String, String, String> {
    val rawToken = KeysAndAuth.generateTokenB64u()
    val idBytes = KeysAndAuth.randomBytes(8)
    val tokenId = "dt_${KeysAndAuth.toLowerHex(idBytes)}"
    val tokenHashHex = KeysAndAuth.hashDepositToken(rawToken)
    val reqBytes = ManifestCodec.json.encodeToString(
        MailboxDepositTokenSpec.serializer(),
        MailboxDepositTokenSpec(tokenId = tokenId, tokenHashHex = tokenHashHex),
    ).toByteArray(StandardCharsets.UTF_8)

    transport.doControl(
        method = "POST",
        pathAndQuery = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/deposit-tokens",
        jsonBodyBytes = reqBytes,
        opts = mailboxAuthOpts(st),
    )
    return Triple(tokenId, tokenHashHex, rawToken)
}

internal suspend fun SyncClient.deleteRelayDepositTokenBestEffort(
    st: SyncClient.InitializedState,
    tokenId: String,
) {
    if (tokenId.isEmpty()) return
    withContext(NonCancellable) {
        withTimeoutOrNull(5_000L) {
            runCatching {
                transport.doControl(
                    method = "DELETE",
                    pathAndQuery = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/deposit-tokens/$tokenId",
                    opts = mailboxAuthOpts(st),
                )
            }
        }
    }
}
