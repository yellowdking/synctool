package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.Crockford
import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.Handshake
import com.yellowdking.synctool.crypto.HandshakeResult
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.envelope.DeviceCard
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.PairBindPayload
import com.yellowdking.synctool.envelope.PairOffer
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.SyncUri
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.CancellationException

// --- Mode A Flow 1 Device Bind & Flow 1A / 1B Handshake ---

internal suspend fun SyncClient.initiateDeviceBindInternal(
    st: SyncClient.InitializedState,
    options: PairOptions,
): DeviceCard {
    val sess = runInitiatorHandshake(st, Handshake.PURPOSE_PAIR, options)
    var registeredTokenId = ""
    var bindSucceeded = false
    try {
        val localBind = buildLocalPairBind(st, options.label)
        registeredTokenId = localBind.inboundTokenId

        val myJson = ManifestCodec.json.encodeToString(PairBindPayload.serializer(), localBind.payload)
            .toByteArray(StandardCharsets.UTF_8)
        val ctA = try {
            Handshake.sealPairBind(sess.hs.sessionKey, sess.hs.prk, sess.hs.th, isInitiator = true, plaintext = myJson)
        } finally {
            KeysAndAuth.zeroBytes(myJson)
        }
        val frameA = ManifestCodec.json.encodeToString(
            PairBindWire.serializer(),
            PairBindWire(ct = KeysAndAuth.b64uEncode(ctA)),
        ).toByteArray(StandardCharsets.UTF_8)

        sess.lastSeq = postRoomMessage(sess.roomId, sess.token, "handshake", frameA)

        val (peerMsg, _) = waitForPeerRoomMessage(sess.roomId, sess.token, "receiver", sess.lastSeq)
        val peerBind = decodeAndOpenPeerPairBind(sess, peerMsg, fromInitiator = false)
        val card = verifyAndSavePeerBind(st, peerBind, localBind.inboundTokenId, localBind.inboundTokenHash)
        bindSucceeded = true
        closeRoomBestEffort(sess.roomId, sess.token, "completed")
        return card
    } finally {
        sess.hs.zero()
        if (!bindSucceeded && registeredTokenId.isNotEmpty()) {
            deleteRelayDepositTokenBestEffort(st, registeredTokenId)
        }
    }
}

internal suspend fun SyncClient.acceptDeviceBindInternal(
    st: SyncClient.InitializedState,
    pairInput: String,
    options: PairOptions,
): DeviceCard {
    val (roomId, oob) = parseRoomInput(pairInput)
    try {
        val (joined, m1) = joinAndReadM1(roomId)
        if (m1.purpose != Handshake.PURPOSE_PAIR) {
            closeRoomBestEffort(roomId, joined.receiverToken, "verify_failed")
            throw SyncError(ErrorCode.ERR_INVALID_STATE, rawMessage = "room purpose is not pair")
        }
        // ST-P0-1: runResponderHandshake enforces upfront non-null onSASConfirm before M2 and invokes onSASConfirm immediately after M4!
        val sess = runResponderHandshake(joined, m1, oob, options.onSASDisplay, options.onSASConfirm)
        var registeredTokenId = ""
        var bindSucceeded = false
        try {
            // Wait for Initiator's encrypted pair_bind frame (after both sides confirmed SAS in mode=2)
            val (peerMsg, nextSeq) = waitForPeerRoomMessage(sess.roomId, sess.token, "sender", sess.lastSeq)
            sess.lastSeq = nextSeq
            val peerBind = decodeAndOpenPeerPairBind(sess, peerMsg, fromInitiator = true)
            // Validate peer DeviceCard signature before saving or registering deposit token
            verifyPeerBindCardOnly(peerBind, sess.roomId, sess.token)

            val localBind = buildLocalPairBind(st, options.label)
            registeredTokenId = localBind.inboundTokenId

            val myJson = ManifestCodec.json.encodeToString(PairBindPayload.serializer(), localBind.payload)
                .toByteArray(StandardCharsets.UTF_8)
            val ctB = try {
                Handshake.sealPairBind(sess.hs.sessionKey, sess.hs.prk, sess.hs.th, isInitiator = false, plaintext = myJson)
            } finally {
                KeysAndAuth.zeroBytes(myJson)
            }
            val frameB = ManifestCodec.json.encodeToString(
                PairBindWire.serializer(),
                PairBindWire(ct = KeysAndAuth.b64uEncode(ctB)),
            ).toByteArray(StandardCharsets.UTF_8)

            postRoomMessage(sess.roomId, sess.token, "handshake", frameB)
            val card = verifyAndSavePeerBind(st, peerBind, localBind.inboundTokenId, localBind.inboundTokenHash)
            bindSucceeded = true
            return card
        } finally {
            sess.hs.zero()
            if (!bindSucceeded && registeredTokenId.isNotEmpty()) {
                deleteRelayDepositTokenBestEffort(st, registeredTokenId)
            }
        }
    } finally {
        KeysAndAuth.zeroBytes(oob)
    }
}

internal suspend fun SyncClient.runInitiatorHandshake(
    st: SyncClient.InitializedState,
    purpose: String,
    options: PairOptions,
): ActiveRoomSession {
    val mode = if (options.mode == 0) Handshake.MODE_QR_OOB else options.mode
    if (mode != Handshake.MODE_QR_OOB && mode != Handshake.MODE_COMMIT_SAS) {
        throw SyncError(ErrorCode.ERR_BAD_REQUEST, rawMessage = "invalid handshake mode (use 1 or 2)")
    }

    val roomId = Crockford.generateRoomId()
    val (ephASk, ephAPub) = KeysAndAuth.generateEphemeralX25519()
    val nA = KeysAndAuth.randomBytes(Handshake.HS_NONCE_SIZE)
    val oob = if (mode == Handshake.MODE_QR_OOB) KeysAndAuth.randomBytes(Handshake.OOB_SECRET_SIZE) else ByteArray(0)
    val commitA = if (mode == Handshake.MODE_COMMIT_SAS) Handshake.computeCommitA(purpose, roomId, ephAPub, nA) else ByteArray(0)

    try {
        val m1 = if (mode == Handshake.MODE_QR_OOB) {
            HsM1Wire(
                mode = mode,
                purpose = purpose,
                eA = KeysAndAuth.b64uEncode(ephAPub),
                nA = KeysAndAuth.b64uEncode(nA),
            )
        } else {
            HsM1Wire(
                mode = mode,
                purpose = purpose,
                commitA = KeysAndAuth.b64uEncode(commitA),
            )
        }
        val m1Bytes = ManifestCodec.json.encodeToString(HsM1Wire.serializer(), m1).toByteArray(StandardCharsets.UTF_8)
        val created = createRoom(roomId, options.ttlSec, m1Bytes)
        var lastSeq = created.seq

        val offer = PairOffer(
            version = 1,
            roomId = roomId,
            mode = mode,
            purpose = purpose,
            endpoint = if (options.includeRelay) transport.profile.endpoint else "",
            spkiPins = if (options.includeRelay) transport.profile.resolvedPins else emptyList(),
            expiresAt = created.expiresAt,
            oobSecret = oob,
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
                    roomId = roomId,
                    displayCode = dispCode,
                    mode = mode,
                    purpose = purpose,
                    pairUri = pairUri,
                    expiresAt = created.expiresAt,
                )
            )
        } catch (t: Throwable) {
            closeRoomBestEffort(roomId, created.senderToken, "cancelled")
            throw t
        }

        val (m2Wire, seqAfterM2) = try {
            waitForPeerRoomMessage(roomId, created.senderToken, "receiver", lastSeq)
        } catch (t: Throwable) {
            if (t is CancellationException) {
                closeRoomBestEffort(roomId, created.senderToken, "cancelled")
            }
            throw t
        }
        lastSeq = seqAfterM2

        val m2 = decodeM2OrBurn(roomId, created.senderToken, mode, m2Wire)
        val pubB = decodeExactBytesOrBurn(roomId, created.senderToken, m2.eB, 32, "invalid M2 e_b")
        val nB = decodeExactBytesOrBurn(roomId, created.senderToken, m2.nB, Handshake.HS_NONCE_SIZE, "invalid M2 n_b")

        val hs: HandshakeResult
        if (mode == Handshake.MODE_QR_OOB) {
            hs = try {
                Handshake.deriveQrOobSession(purpose, roomId, ephASk, pubB, ephAPub, nA, pubB, nB, oob)
            } catch (e: CryptoException) {
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "derive qr_oob session", rawCause = e)
            }
            val macB = try {
                KeysAndAuth.b64uDecode(m2.macB.orEmpty())
            } catch (_: Exception) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "invalid M2 mac_b encoding")
            }
            try {
                Handshake.verifyMac(hs.macB, macB)
            } catch (_: CryptoException) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "M2 mac_b verification failed (wrong oob_secret or MITM)")
            }

            val m3Bytes = ManifestCodec.json.encodeToString(
                HsM3Wire.serializer(),
                HsM3Wire(mode = mode, macA = KeysAndAuth.b64uEncode(hs.macA)),
            ).toByteArray(StandardCharsets.UTF_8)
            try {
                lastSeq = postRoomMessage(roomId, created.senderToken, "handshake", m3Bytes)
            } catch (t: Throwable) {
                hs.zero()
                throw t
            }
        } else {
            hs = try {
                Handshake.deriveSasSession(purpose, roomId, ephASk, pubB, commitA, ephAPub, nA, pubB, nB)
            } catch (e: CryptoException) {
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "derive sas session", rawCause = e)
            }

            val m3Bytes = ManifestCodec.json.encodeToString(
                HsM3Wire.serializer(),
                HsM3Wire(
                    mode = mode,
                    eA = KeysAndAuth.b64uEncode(ephAPub),
                    nA = KeysAndAuth.b64uEncode(nA),
                    macA = KeysAndAuth.b64uEncode(hs.macA),
                ),
            ).toByteArray(StandardCharsets.UTF_8)
            try {
                lastSeq = postRoomMessage(roomId, created.senderToken, "handshake", m3Bytes)
            } catch (t: Throwable) {
                hs.zero()
                throw t
            }

            val (m4Wire, seqAfterM4) = try {
                waitForPeerRoomMessage(roomId, created.senderToken, "receiver", lastSeq)
            } catch (t: Throwable) {
                hs.zero()
                if (t is CancellationException) {
                    closeRoomBestEffort(roomId, created.senderToken, "cancelled")
                }
                throw t
            }
            lastSeq = seqAfterM4

            val m4 = try {
                val raw = KeysAndAuth.b64uDecode(m4Wire.msgB64)
                ManifestCodec.json.decodeFromString(HsM4Wire.serializer(), String(raw, StandardCharsets.UTF_8))
            } catch (_: Exception) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M4 payload")
            }
            if (m4.protoV != 1 || m4.mode != mode) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M4 version/mode")
            }
            val macB = try {
                KeysAndAuth.b64uDecode(m4.macB)
            } catch (_: Exception) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "invalid M4 mac_b")
            }
            try {
                Handshake.verifyMac(hs.macB, macB)
            } catch (_: CryptoException) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "M4 mac_b verification failed")
            }

            val sasInputCb = options.onSASInput
            if (sasInputCb == null) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "cancelled")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "mode=2 requires onSASInput callback")
            }
            var matched = false
            for (attempt in 0 until 3) {
                val entered = try {
                    sasInputCb.invoke()
                } catch (ce: CancellationException) {
                    hs.zero()
                    closeRoomBestEffort(roomId, created.senderToken, "cancelled")
                    throw ce
                } catch (e: Throwable) {
                    hs.zero()
                    closeRoomBestEffort(roomId, created.senderToken, "rejected")
                    throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "SAS verification rejected", rawCause = e)
                }
                val ok = try {
                    Handshake.verifySas(hs.sasStr, entered)
                    true
                } catch (_: CryptoException) {
                    false
                }
                if (ok) {
                    matched = true
                    break
                }
            }
            if (!matched) {
                hs.zero()
                closeRoomBestEffort(roomId, created.senderToken, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "SAS mismatch — room burned")
            }
        }

        return ActiveRoomSession(
            roomId = roomId,
            pipeId = created.pipeId,
            token = created.senderToken,
            lastSeq = lastSeq,
            hs = hs,
        )
    } finally {
        KeysAndAuth.zeroBytes(ephASk, nA, oob)
    }
}

internal suspend fun SyncClient.runResponderHandshake(
    joined: RoomJoinResp,
    m1: HsM1Wire,
    oobSecret: ByteArray,
    onSASDisplay: ((String) -> Unit)?,
    onSASConfirm: (suspend (sas: String) -> Boolean)?,
): ActiveRoomSession {
    val roomId = joined.roomId
    val token = joined.receiverToken
    var lastSeq = joined.seq
    val mode = m1.mode
    val purpose = m1.purpose

    if (mode != Handshake.MODE_QR_OOB && mode != Handshake.MODE_COMMIT_SAS) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "unsupported handshake mode $mode")
    }
    // ST-P0-1: Mandatory upfront fail-closed onSASConfirm gate on Responder in Flow 1B (mode=2) BEFORE M2.
    if (mode == Handshake.MODE_COMMIT_SAS && onSASConfirm == null) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(
            code = ErrorCode.ERR_SAS_MISMATCH,
            retryable = false,
            rawMessage = "mode=2 responder requires mandatory onSASConfirm callback — room burned",
        )
    }

    val (ephBSk, ephBPub) = KeysAndAuth.generateEphemeralX25519()
    val nB = KeysAndAuth.randomBytes(Handshake.HS_NONCE_SIZE)
    try {
        val hs: HandshakeResult
        if (mode == Handshake.MODE_QR_OOB) {
            if (oobSecret.size != Handshake.OOB_SECRET_SIZE) {
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_URI_INVALID, rawMessage = "mode=1 requires 16B oob_secret")
            }
            val pubA = decodeExactBytesOrBurn(roomId, token, m1.eA, 32, "invalid M1 e_a")
            val nA = decodeExactBytesOrBurn(roomId, token, m1.nA, Handshake.HS_NONCE_SIZE, "invalid M1 n_a")

            hs = try {
                Handshake.deriveQrOobSession(purpose, roomId, ephBSk, pubA, pubA, nA, ephBPub, nB, oobSecret)
            } catch (e: CryptoException) {
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "derive qr_oob session", rawCause = e)
            }

            val m2Bytes = ManifestCodec.json.encodeToString(
                HsM2Wire.serializer(),
                HsM2Wire(
                    mode = mode,
                    eB = KeysAndAuth.b64uEncode(ephBPub),
                    nB = KeysAndAuth.b64uEncode(nB),
                    macB = KeysAndAuth.b64uEncode(hs.macB),
                ),
            ).toByteArray(StandardCharsets.UTF_8)
            try {
                lastSeq = postRoomMessage(roomId, token, "handshake", m2Bytes)
            } catch (t: Throwable) {
                hs.zero()
                throw t
            }

            val (m3Wire, seqAfterM3) = try {
                waitForPeerRoomMessage(roomId, token, "sender", lastSeq)
            } catch (t: Throwable) {
                hs.zero()
                if (t is CancellationException) closeRoomBestEffort(roomId, token, "cancelled")
                throw t
            }
            lastSeq = seqAfterM3

            val m3 = try {
                val raw = KeysAndAuth.b64uDecode(m3Wire.msgB64)
                ManifestCodec.json.decodeFromString(HsM3Wire.serializer(), String(raw, StandardCharsets.UTF_8))
            } catch (_: Exception) {
                hs.zero()
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M3 payload")
            }
            if (m3.protoV != 1 || m3.mode != mode) {
                hs.zero()
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M3 version/mode")
            }
            val macA = try {
                KeysAndAuth.b64uDecode(m3.macA)
            } catch (_: Exception) {
                hs.zero()
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "invalid M3 mac_a")
            }
            try {
                Handshake.verifyMac(hs.macA, macA)
            } catch (_: CryptoException) {
                hs.zero()
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "M3 mac_a verification failed")
            }
        } else {
            val commitA = decodeExactBytesOrBurn(roomId, token, m1.commitA, 32, "invalid M1 commit_a")

            val m2Bytes = ManifestCodec.json.encodeToString(
                HsM2Wire.serializer(),
                HsM2Wire(
                    mode = mode,
                    eB = KeysAndAuth.b64uEncode(ephBPub),
                    nB = KeysAndAuth.b64uEncode(nB),
                ),
            ).toByteArray(StandardCharsets.UTF_8)
            lastSeq = postRoomMessage(roomId, token, "handshake", m2Bytes)

            val (m3Wire, seqAfterM3) = try {
                waitForPeerRoomMessage(roomId, token, "sender", lastSeq)
            } catch (t: Throwable) {
                if (t is CancellationException) closeRoomBestEffort(roomId, token, "cancelled")
                throw t
            }
            lastSeq = seqAfterM3

            val m3 = try {
                val raw = KeysAndAuth.b64uDecode(m3Wire.msgB64)
                ManifestCodec.json.decodeFromString(HsM3Wire.serializer(), String(raw, StandardCharsets.UTF_8))
            } catch (_: Exception) {
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M3 payload")
            }
            if (m3.protoV != 1 || m3.mode != mode) {
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M3 version/mode")
            }
            val pubA = decodeExactBytesOrBurn(roomId, token, m3.eA, 32, "invalid M3 e_a")
            val nA = decodeExactBytesOrBurn(roomId, token, m3.nA, Handshake.HS_NONCE_SIZE, "invalid M3 n_a")
            val macA = decodeExactBytesOrBurn(roomId, token, m3.macA, 32, "invalid M3 mac_a")

            hs = try {
                Handshake.deriveSasSession(purpose, roomId, ephBSk, pubA, commitA, pubA, nA, ephBPub, nB)
            } catch (e: CryptoException.CommitMismatch) {
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "M3 commit_a mismatch — room burned", rawCause = e)
            } catch (e: CryptoException) {
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "derive sas session", rawCause = e)
            }

            try {
                Handshake.verifyMac(hs.macA, macA)
            } catch (_: CryptoException) {
                hs.zero()
                closeRoomBestEffort(roomId, token, "verify_failed")
                throw SyncError(ErrorCode.ERR_SAS_MISMATCH, rawMessage = "M3 mac_a mismatch — room burned")
            }

            val m4Bytes = ManifestCodec.json.encodeToString(
                HsM4Wire.serializer(),
                HsM4Wire(mode = mode, macB = KeysAndAuth.b64uEncode(hs.macB)),
            ).toByteArray(StandardCharsets.UTF_8)
            try {
                lastSeq = postRoomMessage(roomId, token, "handshake", m4Bytes)
            } catch (t: Throwable) {
                hs.zero()
                throw t
            }
            onSASDisplay?.invoke(hs.sasStr)
            try {
                enforceResponderSasConfirm(
                    roomId = roomId,
                    roomToken = token,
                    sas = hs.sasStr,
                    onSASConfirm = onSASConfirm,
                )
            } catch (t: Throwable) {
                hs.zero()
                throw t
            }
        }

        return ActiveRoomSession(
            roomId = roomId,
            pipeId = joined.pipeId,
            token = token,
            lastSeq = lastSeq,
            hs = hs,
        )
    } finally {
        KeysAndAuth.zeroBytes(ephBSk, nB)
    }
}

internal suspend fun SyncClient.enforceResponderSasConfirm(
    roomId: String,
    roomToken: String,
    sas: String,
    onSASConfirm: (suspend (sas: String) -> Boolean)?,
) {
    if (onSASConfirm == null) {
        closeRoomBestEffort(roomId, roomToken, "verify_failed")
        throw SyncError(
            code = ErrorCode.ERR_SAS_MISMATCH,
            retryable = false,
            rawMessage = "mode=2 responder requires mandatory onSASConfirm callback — room burned",
        )
    }
    val approved = try {
        onSASConfirm.invoke(sas)
    } catch (ce: CancellationException) {
        closeRoomBestEffort(roomId, roomToken, "cancelled")
        throw ce
    } catch (_: Throwable) {
        false
    }
    if (!approved) {
        closeRoomBestEffort(roomId, roomToken, "verify_failed")
        throw SyncError(
            code = ErrorCode.ERR_SAS_MISMATCH,
            retryable = false,
            rawMessage = "responder rejected SAS confirmation — room burned",
        )
    }
}
