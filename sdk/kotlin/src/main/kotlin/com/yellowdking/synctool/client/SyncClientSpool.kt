package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.CryptoException
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.crypto.SealedHeader
import com.yellowdking.synctool.envelope.CachedManifestEntry
import com.yellowdking.synctool.envelope.DeviceCard
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.Manifest
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.ParcelInput
import com.yellowdking.synctool.envelope.ReceivedParcel
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.TransferEvent
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

// --- Mode B 0-RTT Spool Upload, Mailbox Sync, Inbox, Fetch, Ack & Revoke ---

internal suspend fun SyncClient.abortUncommittedSpoolBestEffort(itemId: String, uploadToken: String) {
    if (itemId.isEmpty() || uploadToken.isEmpty()) return
    withContext(NonCancellable) {
        withTimeoutOrNull(5_000L) {
            runCatching {
                transport.doControl(
                    method = "DELETE",
                    pathAndQuery = "/v1/spool/$itemId",
                    opts = RequestAuthOptions(uploadToken = uploadToken),
                )
            }
        }
    }
}

internal suspend fun SyncClient.uploadAllSpoolParts(
    itemId: String,
    uploadToken: String,
    prep: PreparedParcel,
    p0Key: ByteArray,
    p0Np: ByteArray,
    blocksPerChunk: Int,
    onProgress: ((TransferEvent) -> Unit)?,
) {
    uploadAllParcelParts(
        mode = DeliveryMode.SPOOL,
        prep = prep,
        p0Key = p0Key,
        p0Np = p0Np,
        blocksPerChunk = blocksPerChunk,
        onProgress = onProgress,
    ) { partId, txIdx, chunkBytes ->
        transport.doSignedWithSkewRetry(
            method = "PUT",
            pathAndQuery = "/v1/spool/$itemId/parts/$partId/chunks/$txIdx",
            bodyBytes = null,
            opts = RequestAuthOptions(
                contentType = "application/octet-stream",
                uploadToken = uploadToken,
                isStream = true,
                streamLength = chunkBytes.size.toLong(),
                streamFactory = { ByteArrayInputStream(chunkBytes) },
            ),
        )
    }
}

internal suspend fun SyncClient.getSpoolChunkBytes(
    st: SyncClient.InitializedState,
    itemId: String,
    partId: Int,
    txIdx: Int,
): ByteArray {
    val out = ByteArrayOutputStream()
    streamSpoolChunk(st, itemId, partId, txIdx) { buf, len ->
        out.write(buf, 0, len)
    }
    return out.toByteArray()
}

internal suspend fun SyncClient.streamSpoolChunk(
    st: SyncClient.InitializedState,
    itemId: String,
    partId: Int,
    txIdx: Int,
    onSlice: (ByteArray, Int) -> Unit,
): Long {
    return transport.withSignedStream(
        method = "GET",
        pathAndQuery = "/v1/spool/$itemId/parts/$partId/chunks/$txIdx",
        opts = mailboxAuthOpts(st),
    ) { resp ->
        drainResponseStream(resp, onSlice)
    }
}

internal suspend fun SyncClient.sendToPeerInternal(
    st: SyncClient.InitializedState,
    targetDeviceId: String,
    parcel: ParcelInput,
    options: SendOptions,
): SendResult {
    val mode = options.deliveryMode.ifEmpty { DeliveryMode.AUTO }
    if (mode != DeliveryMode.AUTO && mode != DeliveryMode.SPOOL && mode != DeliveryMode.PIPE) {
        throw SyncError(ErrorCode.ERR_BAD_REQUEST, rawMessage = "invalid deliveryMode: $mode")
    }

    val card = keyStore.getDevice(targetDeviceId)
    if (card == null || card.revoked) {
        throw SyncError(ErrorCode.ERR_DEVICE_UNTRUSTED, rawMessage = "target device is untrusted or revoked")
    }
    val kemPk = try {
        KeysAndAuth.b64uDecode(card.kemPk)
    } catch (_: Exception) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid target kem_pk")
    }
    if (kemPk.size != 32) {
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "invalid target kem_pk length")
    }
    val recipIdRaw = try {
        KeysAndAuth.fromHex(card.deviceId)
    } catch (_: Exception) {
        throw SyncError(ErrorCode.ERR_DEVICE_UNTRUSTED, rawMessage = "invalid target device_id")
    }
    if (recipIdRaw.size != 16) {
        throw SyncError(ErrorCode.ERR_DEVICE_UNTRUSTED, rawMessage = "invalid target device_id length")
    }

    val caps = capabilities()
    val blocksPerChunk = caps.streaming.blocksPerChunk.takeIf { it > 0 } ?: 16
    val prep = prepareParcel(st, parcel, blocksPerChunk)
    try {
        val (ephSk, _) = KeysAndAuth.generateEphemeralX25519()
        val sealed = try {
            SealedHeader.seal0RttHeaderDeterministic(
                senderKeys = st.deviceKeys,
                ephemeralSk32 = ephSk,
                msgIdRaw16 = prep.msgIdRaw,
                recipientIdRaw16 = recipIdRaw,
                recipientKemPub32 = kemPk,
                createdAt = prep.createdAt,
                manifestSha256 = prep.manifestSha256,
            )
        } catch (e: CryptoException) {
            throw SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, rawMessage = "seal 0-RTT header", rawCause = e)
        } finally {
            KeysAndAuth.zeroBytes(ephSk)
        }

        try {
            val sealedB64 = KeysAndAuth.b64uEncode(sealed.sealedHeader)
            if (mode == DeliveryMode.PIPE) {
                return sendDirectViaPipe(
                    prep = prep,
                    sealedB64 = sealedB64,
                    p0Key = sealed.part0Key,
                    p0Np = sealed.part0NoncePrefix,
                    blocksPerChunk = blocksPerChunk,
                    options = options,
                )
            }

            if (!caps.spool.enabled) {
                throw SyncError(
                    code = ErrorCode.ERR_SPOOL_DISABLED,
                    retryable = false,
                    httpStatus = 403,
                    rawMessage = "relay spool is disabled (--spool=off); use pipe mode",
                    rawDetails = mapOf("suggest_mode" to JsonPrimitive("pipe")),
                )
            }
            if (card.mailboxId.isEmpty() || card.outboundDepositToken.isEmpty()) {
                throw SyncError(
                    code = ErrorCode.ERR_SPOOL_DISABLED,
                    retryable = false,
                    httpStatus = 403,
                    rawMessage = "peer device was paired without mailbox; use pipe mode",
                    rawDetails = mapOf("suggest_mode" to JsonPrimitive("pipe")),
                )
            }
            if (caps.spool.maxItemBytes > 0L && prep.totalEnc > caps.spool.maxItemBytes) {
                throw SyncError(
                    code = ErrorCode.ERR_OFFLINE_QUOTA_EXCEEDED,
                    retryable = false,
                    httpStatus = 413,
                    rawMessage = "parcel exceeds relay spool max_item_bytes",
                    rawDetails = mapOf(
                        "scope" to JsonPrimitive("item"),
                        "max_item_bytes" to JsonPrimitive(caps.spool.maxItemBytes),
                        "total_bytes" to JsonPrimitive(prep.totalEnc),
                        "suggest_mode" to JsonPrimitive("pipe"),
                    ),
                )
            }

            val initReqBytes = ManifestCodec.json.encodeToString(
                SpoolInitReq.serializer(),
                SpoolInitReq(
                    mailboxId = card.mailboxId,
                    declaredTotalBytes = prep.totalEnc,
                    ttlSec = options.ttlSec,
                    sealedHeader = sealedB64,
                    parts = prep.parts,
                ),
            ).toByteArray(StandardCharsets.UTF_8)

            val initResp = transport.doControl(
                method = "POST",
                pathAndQuery = "/v1/spool/init",
                jsonBodyBytes = initReqBytes,
                opts = RequestAuthOptions(depositToken = card.outboundDepositToken),
            )
            val initOut = ManifestCodec.json.decodeFromString(
                SpoolInitResp.serializer(),
                String(initResp.body, StandardCharsets.UTF_8),
            )

            var committed = false
            try {
                uploadAllSpoolParts(
                    itemId = initOut.itemId,
                    uploadToken = initOut.uploadToken,
                    prep = prep,
                    p0Key = sealed.part0Key,
                    p0Np = sealed.part0NoncePrefix,
                    blocksPerChunk = blocksPerChunk,
                    onProgress = options.onProgress,
                )

                val commitResp = transport.doControl(
                    method = "POST",
                    pathAndQuery = "/v1/spool/${initOut.itemId}/commit",
                    jsonBodyBytes = "{}".toByteArray(StandardCharsets.UTF_8),
                    opts = RequestAuthOptions(uploadToken = initOut.uploadToken),
                )
                committed = true
                val commitOut = runCatching {
                    ManifestCodec.json.decodeFromString(
                        SpoolCommitResp.serializer(),
                        String(commitResp.body, StandardCharsets.UTF_8),
                    )
                }.getOrNull()
                val finalExp = commitOut?.expiresAt?.takeIf { it > 0L } ?: initOut.expiresAt

                return SendResult(
                    mode = DeliveryMode.SPOOL,
                    msgId = prep.msgId,
                    itemId = initOut.itemId,
                    totalBytes = prep.totalEnc,
                    expiresAt = finalExp,
                )
            } finally {
                if (!committed) {
                    abortUncommittedSpoolBestEffort(initOut.itemId, initOut.uploadToken)
                }
            }
        } finally {
            KeysAndAuth.zeroBytes(sealed.part0Key, sealed.part0NoncePrefix)
        }
    } finally {
        prep.zero()
    }
}

internal suspend fun SyncClient.syncMailboxInternal(st: SyncClient.InitializedState): MailboxRegisterResponse {
    val allCards = keyStore.listAllDevices()
    val specs = ArrayList<MailboxDepositTokenSpec>(minOf(allCards.size, 16))
    val seenTok = HashSet<String>()
    val revokedPendingCards = ArrayList<DeviceCard>()

    for (rawCard in allCards) {
        var card = rawCard
        if (card.relayId.isEmpty()) {
            val backfilled = if (card.relayOrigin.isNotEmpty()) {
                runCatching { KeysAndAuth.canonicalRelayOrigin(card.relayOrigin) }.getOrNull()?.let { canon ->
                    card.copy(relayOrigin = canon, relayId = KeysAndAuth.deriveRelayId(canon))
                }
            } else {
                card.copy(relayOrigin = transport.profile.endpoint, relayId = transport.profile.relayId)
            }
            if (backfilled != null) {
                card = backfilled
                runCatching { keyStore.putDevice(card) }
            }
        }
        if (card.relayId != transport.profile.relayId) continue
        if (card.revoked) {
            if (card.inboundTokenId.isNotEmpty()) {
                revokedPendingCards.add(card)
            }
            continue
        }
        if (specs.size >= 16 || card.pendingTokenDelete || card.inboundTokenId.isEmpty() || card.inboundTokenHash.length != 64) continue
        if (!seenTok.add(card.inboundTokenId)) continue
        specs.add(
            MailboxDepositTokenSpec(
                tokenId = card.inboundTokenId,
                tokenHashHex = card.inboundTokenHash.lowercase(),
            )
        )
    }

    val reqBytes = ManifestCodec.json.encodeToString(
        MailboxPutReq.serializer(),
        MailboxPutReq(
            authPkB64 = KeysAndAuth.b64uEncode(st.mailboxKeys.authPub),
            depositTokens = specs.takeIf { it.isNotEmpty() },
        ),
    ).toByteArray(StandardCharsets.UTF_8)

    val resp = try {
        transport.doControl(
            method = "PUT",
            pathAndQuery = "/v1/mailboxes/${st.mailboxKeys.mailboxId}",
            jsonBodyBytes = reqBytes,
            opts = mailboxAuthOpts(st),
        )
    } catch (se: SyncError) {
        if (se.code == ErrorCode.ERR_SPOOL_DISABLED) {
            return MailboxRegisterResponse(
                mailboxId = st.mailboxKeys.mailboxId,
                registered = false,
                depositTokenCount = 0,
            )
        }
        throw se
    }

    val regOut = runCatching {
        ManifestCodec.json.decodeFromString(
            MailboxRegisterResponse.serializer(),
            String(resp.body, StandardCharsets.UTF_8),
        )
    }.getOrNull()

    if (specs.isNotEmpty() && (regOut?.depositTokenCount ?: 0) < specs.size) {
        val tokPath = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/deposit-tokens"
        for (sp in specs) {
            val spBytes = ManifestCodec.json.encodeToString(MailboxDepositTokenSpec.serializer(), sp)
                .toByteArray(StandardCharsets.UTF_8)
            try {
                transport.doControl(
                    method = "POST",
                    pathAndQuery = tokPath,
                    jsonBodyBytes = spBytes,
                    opts = mailboxAuthOpts(st),
                )
            } catch (se: SyncError) {
                if (se.code != ErrorCode.ERR_CONFLICT && se.code != ErrorCode.ERR_SPOOL_DISABLED) {
                    throw se
                }
            }
        }
    }

    // ST-P1-8: Retry pending 2-phase deposit token deletes now that we are online.
    val pendingDeletes = LinkedHashSet<String>()
    for (tokId in keyStore.listPendingTokenDeletes()) {
        if (tokId.isNotEmpty()) pendingDeletes.add(tokId)
    }
    for (rc in revokedPendingCards) {
        if (rc.inboundTokenId.isNotEmpty()) pendingDeletes.add(rc.inboundTokenId)
    }
    for (tokId in pendingDeletes) {
        if (tokId in seenTok) {
            keyStore.removePendingTokenDelete(tokId)
            continue
        }
        val deletedOk = try {
            deleteRelayDepositTokenStrict(st, tokId)
            true
        } catch (_: Throwable) {
            false
        }
        if (deletedOk) {
            keyStore.removePendingTokenDelete(tokId)
            for (rc in revokedPendingCards) {
                if (rc.inboundTokenId == tokId) {
                    keyStore.deleteDevice(rc.deviceId)
                }
            }
        }
    }

    return regOut ?: MailboxRegisterResponse(
        mailboxId = st.mailboxKeys.mailboxId,
        registered = true,
        depositTokenCount = specs.size,
    )
}

internal fun isMailboxNotFoundError(se: SyncError): Boolean {
    if (se.code != ErrorCode.ERR_NOT_FOUND) return false
    return (se.details?.get("scope") as? JsonPrimitive)?.contentOrNull == "mailbox"
}

internal suspend fun SyncClient.listRawInboxItems(st: SyncClient.InitializedState): List<InboxItemMeta> {
    val path = "/v1/mailboxes/${st.mailboxKeys.mailboxId}/items"
    val opts = mailboxAuthOpts(st)
    val resp = try {
        transport.doControl("GET", path, opts = opts)
    } catch (se: SyncError) {
        if (isMailboxNotFoundError(se) && runCatching { syncMailboxInternal(st).registered }.getOrDefault(false)) {
            transport.doControl("GET", path, opts = opts)
        } else {
            throw se
        }
    }
    return try {
        ManifestCodec.json.decodeFromString(
            MailboxItemsResp.serializer(),
            String(resp.body, StandardCharsets.UTF_8),
        ).items
    } catch (e: Exception) {
        throw SyncError(ErrorCode.ERR_BAD_REQUEST, httpStatus = resp.statusCode, rawMessage = "decode mailbox items", rawCause = e)
    }
}

internal suspend fun SyncClient.listInboxInternal(
    st: SyncClient.InitializedState,
    filterAppId: String?,
): List<InboxPreview> {
    val items = try {
        listRawInboxItems(st)
    } catch (se: SyncError) {
        if (se.code == ErrorCode.ERR_SPOOL_DISABLED) {
            return emptyList()
        }
        throw se
    }
    val activeIds = items.mapTo(HashSet(items.size)) { it.itemId }
    keyStore.pruneCachedManifests(activeIds)

    val previews = ArrayList<InboxPreview>(items.size)
    for (it in items) {
        val hdrBytes = try {
            KeysAndAuth.b64uDecode(it.sealedHeader)
        } catch (_: Exception) {
            keyStore.deleteCachedManifest(it.itemId)
            continue
        }
        val opened = try {
            openAndVerifySealedHeader(st, hdrBytes)
        } catch (_: SyncError) {
            keyStore.deleteCachedManifest(it.itemId)
            continue
        }

        try {
            val wantManifestShaHex = KeysAndAuth.toLowerHex(opened.manifestSha256)
            val cached = keyStore.getCachedManifest(it.itemId)
            if (cached != null) {
                if (cached.manifest.msgId == opened.msgId && cached.manifestSha256 == wantManifestShaHex) {
                    if (filterAppId.isNullOrEmpty() || cached.manifest.appId == filterAppId) {
                        previews.add(
                            InboxPreview(
                                itemId = it.itemId,
                                createdAt = it.createdAt,
                                expiresAt = it.expiresAt,
                                totalBytes = it.totalBytes,
                                cached = true,
                                manifest = cached.manifest,
                            )
                        )
                    }
                    continue
                } else {
                    keyStore.deleteCachedManifest(it.itemId)
                }
            }

            val p0Layout = it.parts.firstOrNull { p -> p.partId == 0 } ?: continue
            val (manifest, manifestSha) = try {
                pullAndVerifyManifest(
                    msgIdRaw16 = opened.msgIdRaw,
                    msgIdHex = opened.msgId,
                    p0Key32 = opened.part0Key,
                    p0Np7 = opened.part0NoncePrefix,
                    p0Layout = p0Layout,
                    opened = opened,
                    fetchChunk = { txIdx -> getSpoolChunkBytes(st, it.itemId, 0, txIdx) },
                )
            } catch (_: SyncError) {
                continue
            }

            keyStore.putCachedManifest(
                CachedManifestEntry(
                    itemId = it.itemId,
                    cachedAt = System.currentTimeMillis() / 1000L,
                    expiresAt = it.expiresAt,
                    manifestSha256 = KeysAndAuth.toLowerHex(manifestSha),
                    manifest = manifest,
                )
            )

            if (filterAppId.isNullOrEmpty() || manifest.appId == filterAppId) {
                previews.add(
                    InboxPreview(
                        itemId = it.itemId,
                        createdAt = it.createdAt,
                        expiresAt = it.expiresAt,
                        totalBytes = it.totalBytes,
                        cached = false,
                        manifest = manifest,
                    )
                )
            }
        } finally {
            opened.zero()
        }
    }
    return previews
}

internal suspend fun SyncClient.fetchParcelInternal(
    itemId: String,
    options: ReceiveOptions,
    handler: (suspend (ReceivedParcel) -> Unit)?,
): ReceivedParcel {
    val st = ensureInitialized()
    val items = listRawInboxItems(st)
    val target = items.firstOrNull { it.itemId == itemId }
        ?: throw SyncError(ErrorCode.ERR_NOT_FOUND, httpStatus = 404, rawMessage = "inbox item not found: $itemId")

    val hdrBytes = try {
        KeysAndAuth.b64uDecode(target.sealedHeader)
    } catch (_: Exception) {
        keyStore.deleteCachedManifest(itemId)
        throw SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, rawMessage = "decode sealed_header")
    }
    val opened = try {
        openAndVerifySealedHeader(st, hdrBytes)
    } catch (se: SyncError) {
        keyStore.deleteCachedManifest(itemId)
        throw se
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

        val partMap = target.parts.associateBy { it.partId }
        if (target.parts.size != partMap.size) {
            throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "duplicate part_id in spool item parts")
        }
        val p0Layout = partMap[0]
            ?: throw SyncError(ErrorCode.ERR_MANIFEST_INVALID, rawMessage = "spool item missing part_id=0")

        val wantManifestShaHex = KeysAndAuth.toLowerHex(opened.manifestSha256)
        val cached = keyStore.getCachedManifest(itemId)
        val manifest: Manifest = if (
            cached != null &&
            cached.manifest.msgId == opened.msgId &&
            cached.manifestSha256.isNotEmpty() &&
            cached.manifestSha256 == wantManifestShaHex
        ) {
            cached.manifest
        } else {
            val (pulled, pulledSha) = pullAndVerifyManifest(
                msgIdRaw16 = opened.msgIdRaw,
                msgIdHex = opened.msgId,
                p0Key32 = opened.part0Key,
                p0Np7 = opened.part0NoncePrefix,
                p0Layout = p0Layout,
                opened = opened,
                fetchChunk = { txIdx -> getSpoolChunkBytes(st, itemId, 0, txIdx) },
            )
            keyStore.putCachedManifest(
                CachedManifestEntry(
                    itemId = itemId,
                    cachedAt = System.currentTimeMillis() / 1000L,
                    expiresAt = target.expiresAt,
                    manifestSha256 = KeysAndAuth.toLowerHex(pulledSha),
                    manifest = pulled,
                )
            )
            pulled
        }

        if (target.parts.size != 1 + manifest.blobs.size || partMap.size != 1 + manifest.blobs.size) {
            throw SyncError(
                code = ErrorCode.ERR_MANIFEST_INVALID,
                rawMessage = "spool item parts count (${target.parts.size}) does not match 1 + manifest.blobs.size (${1 + manifest.blobs.size})",
            )
        }

        // AppID pre-filter BEFORE downloading any attachment blobs (`ST-P2-1`)
        if (!options.appId.isNullOrEmpty() && manifest.appId != options.appId) {
            throw SyncError(
                code = ErrorCode.ERR_MANIFEST_INVALID,
                rawMessage = "parcel app_id ${manifest.appId} does not match expected ${options.appId}",
            )
        }

        val receivedBlobs = pullAndVerifyBlobs(
            st = st,
            itemId = itemId,
            expiresAt = target.expiresAt,
            msgIdRaw16 = opened.msgIdRaw,
            manifest = manifest,
            partMap = partMap,
            totalBytes = target.totalBytes,
            initialDoneBytes = p0Layout.totalBytes,
            mode = DeliveryMode.SPOOL,
            streamChunkToSink = { partId, txIdx, sink ->
                streamSpoolChunk(st, itemId, partId, txIdx, sink)
            },
            onProgress = options.onProgress,
        )

        val parcel = ReceivedParcel(
            itemId = itemId,
            manifest = manifest,
            blobs = receivedBlobs,
        )
        handler?.invoke(parcel)

        pendingAckItems[itemId] = opened.msgId to opened.createdAt
        if (options.autoAck) {
            ackItemInternal(st, itemId)
        }
        return parcel
    } finally {
        if (claimed) releaseInFlightMsgId(opened.msgId)
        opened.zero()
    }
}

internal suspend fun SyncClient.ackItemInternal(st: SyncClient.InitializedState, itemId: String) {
    val pending = pendingAckItems.remove(itemId)
    if (pending != null) {
        keyStore.markSeenMsgId(pending.first, pending.second, System.currentTimeMillis() / 1000L)
    }
    keyStore.deleteCachedManifest(itemId)

    try {
        transport.doControl(
            method = "POST",
            pathAndQuery = "/v1/spool/$itemId/ack",
            jsonBodyBytes = "{}".toByteArray(StandardCharsets.UTF_8),
            opts = mailboxAuthOpts(st),
        )
    } catch (se: SyncError) {
        if (se.code != ErrorCode.ERR_NOT_FOUND) {
            throw se
        }
    }
}

internal suspend fun SyncClient.revokeDeviceInternal(st: SyncClient.InitializedState, deviceId: String) {
    val card = keyStore.getDevice(deviceId)
        ?: throw SyncError(ErrorCode.ERR_DEVICE_UNTRUSTED, rawMessage = "device not found in keystore")

    val hasToken = card.inboundTokenId.isNotEmpty()
    if (!card.revoked || (hasToken && !card.pendingTokenDelete)) {
        keyStore.putDevice(card.copy(revoked = true, pendingTokenDelete = hasToken))
    }
    if (hasToken) {
        keyStore.addPendingTokenDelete(card.inboundTokenId)
        deleteRelayDepositTokenStrict(st, card.inboundTokenId)
        keyStore.removePendingTokenDelete(card.inboundTokenId)
    }

    keyStore.deleteDevice(card.deviceId)
}
