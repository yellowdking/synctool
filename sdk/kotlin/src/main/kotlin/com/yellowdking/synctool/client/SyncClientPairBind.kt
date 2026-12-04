package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.Handshake
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.envelope.DeviceCard
import com.yellowdking.synctool.envelope.DeviceCardPayload
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.MailboxBindPayload
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.PairBindPayload
import com.yellowdking.synctool.envelope.SyncError
import java.nio.charset.StandardCharsets
import kotlinx.serialization.json.JsonPrimitive

internal suspend fun SyncClient.decodeM2OrBurn(
    roomId: String,
    token: String,
    expectedMode: Int,
    m2Wire: RoomMessageWire,
): HsM2Wire {
    val raw = try {
        KeysAndAuth.b64uDecode(m2Wire.msgB64)
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "decode M2 base64url")
    }
    val m2 = try {
        ManifestCodec.json.decodeFromString(HsM2Wire.serializer(), String(raw, StandardCharsets.UTF_8))
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M2 payload")
    }
    if (m2.protoV > 1) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(
            code = ErrorCode.ERR_UNSUPPORTED_VERSION,
            rawMessage = "unsupported peer proto_v ${m2.protoV}",
            rawDetails = mapOf("proto_v" to JsonPrimitive(m2.protoV), "supported_proto_v" to JsonPrimitive(1)),
        )
    }
    if (m2.protoV != 1 || m2.mode != expectedMode) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "invalid M2 proto_v or mode")
    }
    return m2
}

internal suspend fun SyncClient.decodeExactBytesOrBurn(
    roomId: String,
    token: String,
    b64u: String?,
    expectedLen: Int,
    errMsg: String,
): ByteArray {
    if (b64u.isNullOrEmpty()) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = errMsg)
    }
    val decoded = try {
        KeysAndAuth.b64uDecode(b64u)
    } catch (_: Exception) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = errMsg)
    }
    if (decoded.size != expectedLen) {
        KeysAndAuth.zeroBytes(decoded)
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = errMsg)
    }
    return decoded
}

// --- PairBind Helpers ---

internal suspend fun SyncClient.buildLocalPairBind(
    st: SyncClient.InitializedState,
    labelOverride: String,
): LocalPairBindBundle {
    val label = labelOverride.trim().ifEmpty { st.deviceLabel }
    // Pure local wall clock for signed DeviceCard.issuedAt (`ST-P1-6`)
    val issuedAt = System.currentTimeMillis() / 1000L
    val cardSig = KeysAndAuth.signDeviceCard(st.deviceKeys.signSeed, st.deviceKeys.kemPubBytes, issuedAt)
    val deviceCardPayload = DeviceCardPayload(
        deviceId = st.deviceKeys.deviceId,
        signPk = KeysAndAuth.b64uEncode(st.deviceKeys.signPub),
        kemPk = KeysAndAuth.b64uEncode(st.deviceKeys.kemPubBytes),
        issuedAt = issuedAt,
        cardSig = KeysAndAuth.b64uEncode(cardSig),
        label = label,
        platform = platform,
    )

    val caps = capabilities()
    var inboundTokenId = ""
    var inboundTokenHash = ""
    var mailboxPayload: MailboxBindPayload? = null
    if (caps.spool.enabled) {
        if (syncMailboxInternal(st).registered) {
            val reg = try {
                registerPeerDepositToken(st)
            } catch (se: SyncError) {
                if (se.code == ErrorCode.ERR_SPOOL_DISABLED) null else throw se
            }
            if (reg != null) {
                inboundTokenId = reg.first
                inboundTokenHash = reg.second
                mailboxPayload = MailboxBindPayload(
                    relayOrigin = transport.profile.endpoint,
                    mailboxId = st.mailboxKeys.mailboxId,
                    depositToken = reg.third,
                )
            }
        }
    }

    return LocalPairBindBundle(
        payload = PairBindPayload(deviceCard = deviceCardPayload, mailbox = mailboxPayload),
        inboundTokenId = inboundTokenId,
        inboundTokenHash = inboundTokenHash,
    )
}

internal suspend fun SyncClient.decodeAndOpenPeerPairBind(
    sess: ActiveRoomSession,
    peerMsg: RoomMessageWire,
    fromInitiator: Boolean,
): PairBindPayload {
    val pbWire = try {
        val raw = KeysAndAuth.b64uDecode(peerMsg.msgB64)
        ManifestCodec.json.decodeFromString(PairBindWire.serializer(), String(raw, StandardCharsets.UTF_8))
    } catch (_: Exception) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode peer pair_bind envelope")
    }
    if (pbWire.protoV != 1 || pbWire.op != "pair_bind") {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "invalid peer pair_bind op")
    }
    val ct = try {
        KeysAndAuth.b64uDecode(pbWire.ct)
    } catch (_: Exception) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decode peer pair_bind ciphertext")
    }
    val pt = try {
        Handshake.openPairBind(sess.hs.sessionKey, sess.hs.prk, sess.hs.th, fromInitiator = fromInitiator, ciphertext = ct)
    } catch (e: CryptoException) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "decrypt peer pair_bind", rawCause = e)
    }
    return try {
        ManifestCodec.json.decodeFromString(PairBindPayload.serializer(), String(pt, StandardCharsets.UTF_8))
    } catch (e: Exception) {
        closeRoomBestEffort(sess.roomId, sess.token, "verify_failed")
        throw SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, rawMessage = "parse peer pair_bind JSON", rawCause = e)
    } finally {
        KeysAndAuth.zeroBytes(pt)
    }
}

private fun verifyPeerDeviceCardFields(peerBind: PairBindPayload) {
    val signPk = runCatching { KeysAndAuth.b64uDecode(peerBind.deviceCard.signPk) }.getOrNull()
    val kemPk = runCatching { KeysAndAuth.b64uDecode(peerBind.deviceCard.kemPk) }.getOrNull()
    val cardSig = runCatching { KeysAndAuth.b64uDecode(peerBind.deviceCard.cardSig) }.getOrNull()
    if (signPk == null || kemPk == null || cardSig == null) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid peer device card encoding")
    }
    try {
        KeysAndAuth.verifyDeviceCard(
            deviceId = peerBind.deviceCard.deviceId,
            signPk = signPk,
            kemPk = kemPk,
            issuedAt = peerBind.deviceCard.issuedAt,
            cardSig = cardSig,
        )
    } catch (e: Exception) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "peer device card signature invalid", rawCause = e)
    }
}

internal suspend fun SyncClient.verifyPeerBindCardOnly(
    peerBind: PairBindPayload,
    roomId: String,
    token: String,
) {
    try {
        verifyPeerDeviceCardFields(peerBind)
    } catch (se: SyncError) {
        closeRoomBestEffort(roomId, token, "verify_failed")
        throw se
    }
}

internal suspend fun SyncClient.verifyAndSavePeerBind(
    st: SyncClient.InitializedState,
    peerBind: PairBindPayload,
    inboundTokenId: String,
    inboundTokenHash: String,
): DeviceCard {
    verifyPeerDeviceCardFields(peerBind)

    var relayOrigin = transport.profile.endpoint
    var relayId = transport.profile.relayId
    var mailboxId = ""
    var outboundDepositToken = ""
    val mb = peerBind.mailbox
    if (mb != null) {
        relayOrigin = mb.relayOrigin
        runCatching { KeysAndAuth.canonicalRelayOrigin(mb.relayOrigin) }.onSuccess { canon ->
            relayOrigin = canon
            relayId = KeysAndAuth.deriveRelayId(canon)
        }
        mailboxId = mb.mailboxId
        outboundDepositToken = mb.depositToken
    }

    val cleanDeviceId = peerBind.deviceCard.deviceId.lowercase()
    val prevCard = keyStore.getDevice(cleanDeviceId)

    val card = DeviceCard(
        deviceId = cleanDeviceId,
        label = peerBind.deviceCard.label,
        platform = peerBind.deviceCard.platform.orEmpty(),
        signPk = peerBind.deviceCard.signPk,
        kemPk = peerBind.deviceCard.kemPk,
        issuedAt = peerBind.deviceCard.issuedAt,
        cardSig = peerBind.deviceCard.cardSig,
        relayOrigin = relayOrigin,
        relayId = relayId,
        mailboxId = mailboxId,
        outboundDepositToken = outboundDepositToken,
        inboundTokenId = inboundTokenId,
        inboundTokenHash = inboundTokenHash,
        pairedAt = System.currentTimeMillis() / 1000L,
        revoked = false,
    )
    keyStore.putDevice(card)

    // Clean up superseded deposit_token on re-pair (`ST-P1-8`), queuing pending delete on transient failure
    if (prevCard != null && prevCard.inboundTokenId.isNotEmpty() && prevCard.inboundTokenId != inboundTokenId) {
        try {
            deleteRelayDepositTokenStrict(st, prevCard.inboundTokenId)
        } catch (_: Throwable) {
            keyStore.addPendingTokenDelete(prevCard.inboundTokenId)
        }
    }
    return card
}
