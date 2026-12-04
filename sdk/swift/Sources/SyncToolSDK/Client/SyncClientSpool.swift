import Foundation

private let maxFutureCreatedAtSkewSec: Int64 = 600
private let watchDedupFifoCap: Int = 4096

extension SyncClient {
    internal nonisolated func mailboxAuthOpts(_ st: InitializedState, acceptSse: Bool = false) -> RequestAuthOptions {
        RequestAuthOptions(mailboxId: st.mailboxKeys.mailboxId, mailboxAuthSeed32: st.mailboxKeys.authSeed, acceptSse: acceptSse)
    }

    internal static func isMailboxNotFoundError(_ se: SyncError) -> Bool {
        se.code == .errNotFound && se.details["scope"] == "mailbox"
    }

    // MARK: - Deposit Tokens, Replay Guard & SealedHeader Verification

    internal func registerPeerDepositToken(st: InitializedState) async throws -> (String, String, String) {
        let rawToken = try SyncCrypto.generateTokenB64u(), tokenId = "dt_\(SyncCrypto.hexEncode(try SyncCrypto.randomBytes(8)))", tokenHashHex = SyncCrypto.hashDepositToken(rawToken)
        _ = try await transport.doControl(method: "POST", pathAndQuery: "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/deposit-tokens", jsonBodyBytes: try JSONEncoder().encode(MailboxDepositTokenSpec(tokenId: tokenId, tokenHashHex: tokenHashHex)), opts: mailboxAuthOpts(st))
        return (tokenId, tokenHashHex, rawToken)
    }

    internal func deleteRelayDepositTokenStrict(st: InitializedState, tokenId: String) async throws {
        guard !tokenId.isEmpty else { return }
        do { _ = try await transport.doControl(method: "DELETE", pathAndQuery: "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/deposit-tokens/\(tokenId)", opts: mailboxAuthOpts(st)) }
        catch let se as SyncError where se.code == .errNotFound || se.code == .errSpoolDisabled {}
    }

    internal func deleteRelayDepositTokenBestEffort(st: InitializedState, tokenId: String) async {
        guard !tokenId.isEmpty else { return }
        let tr = self.transport, opts = mailboxAuthOpts(st), path = "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/deposit-tokens/\(tokenId)"
        await Task.detached { _ = try? await tr.doControl(method: "DELETE", pathAndQuery: path, opts: opts) }.value
    }

    internal func claimInFlightMsgId(_ msgId: String) throws {
        let norm = msgId.lowercased()
        guard inFlightMsgIds.insert(norm).inserted else { throw SyncError(code: .errMsgReplayDetected, message: "msg_id is already being processed concurrently", details: ["msg_id": norm]) }
    }

    internal func releaseInFlightMsgId(_ msgId: String) { inFlightMsgIds.remove(msgId.lowercased()) }

    internal func openAndVerifySealedHeader(st: InitializedState, hdrBytes: Data) async throws -> OpenedSealedHeader {
        let (_, msgIdHex) = try SyncSealedHeader.parseClearHeaderMsgId(hdrBytes)
        if try await keyStore.hasSeenMsgId(msgIdHex) { throw SyncError(code: .errMsgReplayDetected, message: "msg_id already processed (replay rejected)", details: ["msg_id": msgIdHex]) }
        var cardMap: [String: DeviceCard] = [:]
        for c in try await keyStore.listDevices() where !c.revoked { cardMap[c.deviceId.lowercased()] = c }
        let opened = try SyncSealedHeader.open0RttHeader(recipientKeys: st.deviceKeys, sealedHeader: hdrBytes) { senderId in
            guard let card = cardMap[senderId.lowercased()], !card.revoked, let pk = try? SyncCrypto.b64uDecode(card.signPk), pk.count == 32 else { return nil }
            return pk
        }
        let nowSec = Int64(Date().timeIntervalSince1970), watermark = try await keyStore.getReplayWatermark()
        let minAllowed = max(0, max(nowSec - defaultSeenMsgRetentionDays * 86_400, watermark))
        guard opened.createdAt >= minAllowed && opened.createdAt <= nowSec + maxFutureCreatedAtSkewSec else {
            throw SyncError(code: .errMsgReplayDetected, message: "sealed_header created_at outside freshness window", details: ["msg_id": opened.msgId, "created_at": "\(opened.createdAt)"])
        }
        return opened
    }

    // MARK: - Mode B Blinded Mailboxes, Spool Upload/Download, Watch & Two-Phase Revoke

    internal func registerMailboxInternal() async throws -> MailboxRegisterResponse {
        let st = try await ensureInitialized()
        let reqBytes = try JSONEncoder().encode(MailboxPutReq(authPkB64: SyncCrypto.b64uEncode(st.mailboxKeys.authPk), depositTokens: nil))
        do {
            let resp = try await transport.doControl(method: "PUT", pathAndQuery: "/v1/mailboxes/\(st.mailboxKeys.mailboxId)", jsonBodyBytes: reqBytes, opts: mailboxAuthOpts(st))
            return try JSONDecoder().decode(MailboxRegisterResponse.self, from: resp.body)
        } catch let se as SyncError where se.code == .errSpoolDisabled {
            return MailboxRegisterResponse(mailboxId: st.mailboxKeys.mailboxId, registered: false, depositTokenCount: 0)
        }
    }

    internal func syncMailboxInternal(_ st: InitializedState) async throws -> Bool {
        var specs: [MailboxDepositTokenSpec] = [], seenTok = Set<String>(), revokedPendingCards: [DeviceCard] = []
        for var card in try await keyStore.listAllDevices() {
            if card.relayId.isEmpty {
                if !card.relayOrigin.isEmpty, let canon = try? SyncCrypto.canonicalRelayOrigin(card.relayOrigin) { card.relayOrigin = canon; card.relayId = SyncCrypto.deriveRelayId(canon) }
                else { card.relayOrigin = transport.profile.endpoint; card.relayId = transport.profile.relayId }
                try? await keyStore.putDevice(card)
            }
            if card.relayId != transport.profile.relayId { continue }
            if card.revoked { if !card.inboundTokenId.isEmpty { revokedPendingCards.append(card) }; continue }
            if card.pendingTokenDelete || card.inboundTokenId.isEmpty || card.inboundTokenHash.count != 64 { continue }
            if seenTok.insert(card.inboundTokenId).inserted && specs.count < 16 { specs.append(MailboxDepositTokenSpec(tokenId: card.inboundTokenId, tokenHashHex: card.inboundTokenHash.lowercased())) }
        }
        let reqBytes = try JSONEncoder().encode(MailboxPutReq(authPkB64: SyncCrypto.b64uEncode(st.mailboxKeys.authPk), depositTokens: specs.isEmpty ? nil : specs))
        let resp: RawHttpResponse
        do { resp = try await transport.doControl(method: "PUT", pathAndQuery: "/v1/mailboxes/\(st.mailboxKeys.mailboxId)", jsonBodyBytes: reqBytes, opts: mailboxAuthOpts(st)) }
        catch let se as SyncError where se.code == .errSpoolDisabled { return false }
        let regOut = try? JSONDecoder().decode(MailboxRegisterResponse.self, from: resp.body)
        if !specs.isEmpty && (regOut?.depositTokenCount ?? 0) < specs.count {
            let tokPath = "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/deposit-tokens"
            for sp in specs {
                do { _ = try await transport.doControl(method: "POST", pathAndQuery: tokPath, jsonBodyBytes: try JSONEncoder().encode(sp), opts: mailboxAuthOpts(st)) }
                catch let se as SyncError where se.code == .errConflict || se.code == .errSpoolDisabled {}
            }
        }
        var pendingDeletes = try await keyStore.listPendingTokenDeletes().filter { !$0.isEmpty }
        for rc in revokedPendingCards where !rc.inboundTokenId.isEmpty && !pendingDeletes.contains(rc.inboundTokenId) { pendingDeletes.append(rc.inboundTokenId) }
        for tokId in pendingDeletes {
            if seenTok.contains(tokId) { try await keyStore.removePendingTokenDelete(tokId); continue }
            if (try? await deleteRelayDepositTokenStrict(st: st, tokenId: tokId)) != nil {
                try await keyStore.removePendingTokenDelete(tokId)
                for rc in revokedPendingCards where rc.inboundTokenId == tokId { try await keyStore.deleteDevice(rc.deviceId) }
            }
        }
        return true
    }

    internal func sendToPeerInternal(targetDeviceId: String, parcel: ParcelInput, options: SendOptions) async throws -> SendResult {
        let st = try await ensureInitialized(), mode = options.deliveryMode.isEmpty ? DeliveryMode.auto : options.deliveryMode
        guard [DeliveryMode.auto, DeliveryMode.spool, DeliveryMode.pipe].contains(mode) else { throw SyncError(code: .errBadRequest, message: "invalid deliveryMode: \(mode)") }
        guard let card = try await keyStore.getDevice(targetDeviceId), !card.revoked else { throw SyncError(code: .errDeviceUntrusted, message: "target device is untrusted or revoked") }
        guard let kemPk = try? SyncCrypto.b64uDecode(card.kemPk), kemPk.count == 32 else { throw SyncError(code: .errCryptoSignatureInvalid, message: "invalid target kem_pk") }
        guard let recipIdRaw = try? SyncCrypto.hexDecode(card.deviceId), recipIdRaw.count == 16 else { throw SyncError(code: .errDeviceUntrusted, message: "invalid target device_id") }
        let caps = try await capabilities(), bpc = caps.streaming.blocksPerChunk > 0 ? caps.streaming.blocksPerChunk : 16
        let prep = try prepareParcel(st: st, input: parcel, blocksPerChunk: bpc), (ephSk, _) = try SyncCrypto.x25519Generate()
        let sealed = try SyncSealedHeader.seal0RttHeaderDeterministic(senderKeys: st.deviceKeys, ephemeralSk32: ephSk, msgIdRaw16: prep.msgIdRaw, recipientIdRaw16: recipIdRaw, recipientKemPub32: kemPk, createdAt: prep.createdAt, manifestSha256: prep.manifestSha256)
        let sealedB64 = SyncCrypto.b64uEncode(sealed.sealedHeader)
        if mode == DeliveryMode.pipe { return try await sendDirectViaPipe(prep: prep, sealedB64: sealedB64, p0Key: sealed.part0Key, p0Np: sealed.part0NoncePrefix, blocksPerChunk: bpc, options: options) }
        guard caps.spool.enabled && !card.mailboxId.isEmpty && !card.outboundDepositToken.isEmpty else {
            throw SyncError(code: .errSpoolDisabled, message: "relay spool is disabled or peer paired without mailbox; use pipe mode", retryable: false, httpStatus: 403, details: ["suggest_mode": "pipe"])
        }
        if caps.spool.maxItemBytes > 0 && prep.totalEnc > caps.spool.maxItemBytes {
            throw SyncError(code: .errOfflineQuotaExceeded, message: "parcel exceeds relay spool max_item_bytes", retryable: false, httpStatus: 413, details: ["scope": "item", "max_item_bytes": "\(caps.spool.maxItemBytes)", "total_bytes": "\(prep.totalEnc)", "suggest_mode": "pipe"])
        }
        let initReq = SpoolInitReq(mailboxId: card.mailboxId, declaredTotalBytes: prep.totalEnc, ttlSec: options.ttlSec, sealedHeader: sealedB64, parts: prep.parts)
        let initResp = try await transport.doControl(method: "POST", pathAndQuery: "/v1/spool/init", jsonBodyBytes: try JSONEncoder().encode(initReq), opts: RequestAuthOptions(depositToken: card.outboundDepositToken))
        let initOut = try JSONDecoder().decode(SpoolInitResp.self, from: initResp.body)
        var committed = false
        defer { if !committed { let itemId = initOut.itemId, upTok = initOut.uploadToken, tr = self.transport; Task.detached { _ = try? await tr.doControl(method: "DELETE", pathAndQuery: "/v1/spool/\(itemId)", opts: RequestAuthOptions(uploadToken: upTok)) } } }
        try await uploadAllParcelParts(mode: DeliveryMode.spool, prep: prep, p0Key: sealed.part0Key, p0Np: sealed.part0NoncePrefix, blocksPerChunk: bpc, onProgress: options.onProgress) { partId, txIdx, chunkData in
            _ = try await self.transport.doStreamUpload(method: "PUT", pathAndQuery: "/v1/spool/\(initOut.itemId)/parts/\(partId)/chunks/\(txIdx)", chunkData: chunkData, opts: RequestAuthOptions(uploadToken: initOut.uploadToken))
        }
        let commitResp = try await transport.doControl(method: "POST", pathAndQuery: "/v1/spool/\(initOut.itemId)/commit", jsonBodyBytes: Data("{}".utf8), opts: RequestAuthOptions(uploadToken: initOut.uploadToken))
        committed = true
        let commitOut = try? JSONDecoder().decode(SpoolCommitResp.self, from: commitResp.body)
        return SendResult(mode: DeliveryMode.spool, msgId: prep.msgId, itemId: initOut.itemId, totalBytes: prep.totalEnc, expiresAt: (commitOut?.expiresAt ?? 0) > 0 ? commitOut!.expiresAt : initOut.expiresAt)
    }

    internal func listRawInboxItems(_ st: InitializedState) async throws -> [InboxItemMeta] {
        let path = "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/items", opts = mailboxAuthOpts(st)
        let resp: RawHttpResponse
        do { resp = try await transport.doControl(method: "GET", pathAndQuery: path, opts: opts) }
        catch let se as SyncError where Self.isMailboxNotFoundError(se) {
            if (try? await syncMailboxInternal(st)) == true { resp = try await transport.doControl(method: "GET", pathAndQuery: path, opts: opts) } else { throw se }
        }
        guard let decoded = try? JSONDecoder().decode(MailboxItemsResp.self, from: resp.body) else { throw SyncError(code: .errBadRequest, message: "decode mailbox items failed", httpStatus: resp.statusCode) }
        if !pendingAckItems.isEmpty {
            let activeIds = Set(decoded.items.map(\.itemId))
            pendingAckItems = pendingAckItems.filter { activeIds.contains($0.key) }
        }
        return decoded.items
    }

    /// Two-Phase Inbox Listing (`ST-P0-3`): always verifies `SealedHeader` BEFORE consulting `CachedManifestEntry`.
    internal func listInboxInternal(filterAppId: String?) async throws -> [InboxPreview] {
        let st = try await ensureInitialized()
        let items: [InboxItemMeta]
        do { items = try await listRawInboxItems(st) } catch let se as SyncError where se.code == .errSpoolDisabled { return [] }
        try await keyStore.pruneCachedManifests(Set(items.map(\.itemId)))
        var previews: [InboxPreview] = []
        for it in items {
            guard let hdrBytes = try? SyncCrypto.b64uDecode(it.sealedHeader), let opened = try? await openAndVerifySealedHeader(st: st, hdrBytes: hdrBytes) else {
                try? await keyStore.deleteCachedManifest(it.itemId); continue
            }
            let wantShaHex = SyncCrypto.hexEncode(opened.manifestSha256)
            if let cached = try await keyStore.getCachedManifest(it.itemId) {
                if cached.manifest.msgId == opened.msgId && cached.manifestSha256 == wantShaHex {
                    if (filterAppId ?? "").isEmpty || cached.manifest.appId == filterAppId { previews.append(InboxPreview(itemId: it.itemId, createdAt: it.createdAt, expiresAt: it.expiresAt, totalBytes: it.totalBytes, cached: true, manifest: cached.manifest)) }
                    continue
                }
                try? await keyStore.deleteCachedManifest(it.itemId)
            }
            guard let p0Layout = it.parts.first(where: { $0.partId == 0 }),
                  let (manifest, manifestSha) = try? await pullAndVerifyManifest(msgIdRaw16: opened.msgIdRaw, msgIdHex: opened.msgId, p0Key32: opened.part0Key, p0Np7: opened.part0NoncePrefix, p0Layout: p0Layout, opened: opened, fetchChunk: { txIdx in try await self.transport.fetchChunkData(pathAndQuery: "/v1/spool/\(it.itemId)/parts/0/chunks/\(txIdx)", opts: self.mailboxAuthOpts(st)) }) else { continue }
            try await keyStore.putCachedManifest(CachedManifestEntry(itemId: it.itemId, cachedAt: Int64(Date().timeIntervalSince1970), expiresAt: it.expiresAt, manifestSha256: SyncCrypto.hexEncode(manifestSha), manifest: manifest))
            if (filterAppId ?? "").isEmpty || manifest.appId == filterAppId { previews.append(InboxPreview(itemId: it.itemId, createdAt: it.createdAt, expiresAt: it.expiresAt, totalBytes: it.totalBytes, cached: false, manifest: manifest)) }
        }
        return previews
    }

    internal func fetchParcelInternal(itemId: String, options: ReceiveOptions, handler: (@Sendable (ReceivedParcel) async throws -> Void)?) async throws -> ReceivedParcel {
        let st = try await ensureInitialized(), items = try await listRawInboxItems(st)
        guard let target = items.first(where: { $0.itemId == itemId }) else { throw SyncError(code: .errNotFound, message: "inbox item not found: \(itemId)", httpStatus: 404) }
        guard let hdrBytes = try? SyncCrypto.b64uDecode(target.sealedHeader) else { try? await keyStore.deleteCachedManifest(itemId); throw SyncError(code: .errCryptoSignatureInvalid, message: "decode sealed_header failed") }
        let opened: OpenedSealedHeader
        do { opened = try await openAndVerifySealedHeader(st: st, hdrBytes: hdrBytes) } catch { try? await keyStore.deleteCachedManifest(itemId); throw error }
        try claimInFlightMsgId(opened.msgId); defer { releaseInFlightMsgId(opened.msgId) }
        var partMap: [Int: PartLayout] = [:]; for p in target.parts { partMap[p.partId] = p }
        guard partMap.count == target.parts.count, let p0Layout = partMap[0] else { throw SyncError(code: .errManifestInvalid, message: "invalid or duplicate spool item part layouts") }
        let wantShaHex = SyncCrypto.hexEncode(opened.manifestSha256)
        let manifest: Manifest
        if let cached = try await keyStore.getCachedManifest(itemId), cached.manifest.msgId == opened.msgId && !cached.manifestSha256.isEmpty && cached.manifestSha256 == wantShaHex {
            manifest = cached.manifest
        } else {
            let (pulled, pulledSha) = try await pullAndVerifyManifest(msgIdRaw16: opened.msgIdRaw, msgIdHex: opened.msgId, p0Key32: opened.part0Key, p0Np7: opened.part0NoncePrefix, p0Layout: p0Layout, opened: opened) { txIdx in
                try await self.transport.fetchChunkData(pathAndQuery: "/v1/spool/\(itemId)/parts/0/chunks/\(txIdx)", opts: self.mailboxAuthOpts(st))
            }
            try await keyStore.putCachedManifest(CachedManifestEntry(itemId: itemId, cachedAt: Int64(Date().timeIntervalSince1970), expiresAt: target.expiresAt, manifestSha256: SyncCrypto.hexEncode(pulledSha), manifest: pulled))
            manifest = pulled
        }
        guard target.parts.count == 1 + manifest.blobs.count else { throw SyncError(code: .errManifestInvalid, message: "spool item parts count mismatch") }
        if let wantApp = options.appId, !wantApp.isEmpty, manifest.appId != wantApp { throw SyncError(code: .errManifestInvalid, message: "parcel app_id \(manifest.appId) does not match expected \(wantApp)") }
        let blobs = try await pullAndVerifyBlobs(st: st, itemId: itemId, expiresAt: target.expiresAt, msgIdRaw16: opened.msgIdRaw, manifest: manifest, partMap: partMap, totalBytes: target.totalBytes, initialDoneBytes: p0Layout.totalBytes, mode: DeliveryMode.spool, onProgress: options.onProgress) { partId, txIdx in
            try await self.transport.fetchChunkData(pathAndQuery: "/v1/spool/\(itemId)/parts/\(partId)/chunks/\(txIdx)", opts: self.mailboxAuthOpts(st))
        }
        let parcel = ReceivedParcel(itemId: itemId, manifest: manifest, blobs: blobs)
        if let h = handler { try await h(parcel) }
        pendingAckItems[itemId] = (opened.msgId, opened.createdAt)
        if options.autoAck { try await ackItemInternal(st: st, itemId: itemId) }
        return parcel
    }

    internal func ackItemInternal(st: InitializedState, itemId: String) async throws {
        if let pending = pendingAckItems.removeValue(forKey: itemId) { try await keyStore.markSeenMsgId(pending.msgId, createdAt: pending.createdAt, seenAt: Int64(Date().timeIntervalSince1970)) }
        try await keyStore.deleteCachedManifest(itemId)
        do { _ = try await transport.doControl(method: "POST", pathAndQuery: "/v1/spool/\(itemId)/ack", jsonBodyBytes: Data("{}".utf8), opts: mailboxAuthOpts(st)) }
        catch let se as SyncError where se.code == .errNotFound {}
    }

    internal func watchInboxInternal(initialSinceTs: Int64?, onEvent: @escaping @Sendable (InboxWatchEvent) async throws -> Void) async throws {
        let st = try await ensureInitialized()
        var sinceTs = max(Int64(0), initialSinceTs ?? (transport.relayAuthUnixNow() - 1))
        var seenQueue: [String] = [], seenSet = Set<String>(), usePoll = false, pollCycles = 0, healed404 = false, backoffMs: UInt64 = 250
        func recordDup(_ id: String) -> Bool {
            if id.isEmpty { return false }; if seenSet.contains(id) { return true }
            if seenQueue.count >= watchDedupFifoCap { seenSet.remove(seenQueue.removeFirst()) }
            seenQueue.append(id); seenSet.insert(id); return false
        }
        func checkFatalWatchErr(_ se: SyncError) throws {
            if se.isAuthError || se.isSecurityAlert || se.isVersionMismatch || se.code == .errSpoolDisabled || se.code == .errNotFound || se.code == .errCancelled { throw se }
        }
        while true {
            try Task.checkCancellation()
            let querySince = max(Int64(0), sinceTs - 1)
            if !usePoll {
                let path = "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/events?mode=sse&since_ts=\(querySince)", started = DispatchTime.now().uptimeNanoseconds
                var gotReconnect = false
                do {
                    for try await ev in transport.sseEvents(pathAndQuery: path, opts: mailboxAuthOpts(st, acceptSse: true)) {
                        healed404 = false; backoffMs = 250
                        if ev.event == "new_item", let d = ev.data.data(using: .utf8), let item = try? JSONDecoder().decode(InboxWatchEvent.self, from: d) {
                            if item.createdAt > sinceTs { sinceTs = item.createdAt }
                            if !recordDup(item.itemId) { try await onEvent(item) }
                        } else if ev.event == "reconnect" { gotReconnect = true; break }
                    }
                } catch is CancellationError { throw SyncError(code: .errCancelled, message: "watchInbox cancelled") }
                catch let se as SyncError {
                    if Self.isMailboxNotFoundError(se) && !healed404 { healed404 = true; if (try? await syncMailboxInternal(st)) == true { continue } }
                    try checkFatalWatchErr(se); usePoll = true; pollCycles = 0; try await sleepRetryAfter(se, defaultMs: backoffMs); backoffMs = min(backoffMs * 2, 5_000); continue
                }
                if !gotReconnect && (DispatchTime.now().uptimeNanoseconds - started) < 1_000_000_000 {
                    usePoll = true; pollCycles = 0; try await Task.sleep(nanoseconds: backoffMs * 1_000_000); backoffMs = min(backoffMs * 2, 5_000)
                }
                continue
            }
            let resp: RawHttpResponse
            do { resp = try await transport.doControl(method: "GET", pathAndQuery: "/v1/mailboxes/\(st.mailboxKeys.mailboxId)/events?mode=poll&wait_sec=20&since_ts=\(querySince)", opts: mailboxAuthOpts(st)) }
            catch let se as SyncError {
                if Self.isMailboxNotFoundError(se) && !healed404 { healed404 = true; if (try? await syncMailboxInternal(st)) == true { continue } }
                try checkFatalWatchErr(se); try await sleepRetryAfter(se, defaultMs: backoffMs); backoffMs = min(backoffMs * 2, 5_000); continue
            }
            healed404 = false; backoffMs = 250
            guard let out = try? JSONDecoder().decode(MailboxPollResp.self, from: resp.body) else { throw SyncError(code: .errBadRequest, message: "decode mailbox poll failed", httpStatus: resp.statusCode) }
            for item in out.items {
                if item.createdAt > sinceTs { sinceTs = item.createdAt }
                if !recordDup(item.itemId) { try await onEvent(item) }
            }
            if out.serverTs > sinceTs { sinceTs = out.serverTs }
            pollCycles += 1; if pollCycles >= 6 { usePoll = false; pollCycles = 0 }
        }
    }

    internal func revokeDeviceInternal(deviceId: String) async throws {
        let st = try await ensureInitialized()
        guard var card = try await keyStore.getDevice(deviceId) else { throw SyncError(code: .errDeviceUntrusted, message: "device not found in keystore") }
        let hasToken = !card.inboundTokenId.isEmpty
        if !card.revoked || (hasToken && !card.pendingTokenDelete) { card.revoked = true; card.pendingTokenDelete = hasToken; try await keyStore.putDevice(card) }
        if hasToken {
            try await keyStore.addPendingTokenDelete(card.inboundTokenId)
            try await deleteRelayDepositTokenStrict(st: st, tokenId: card.inboundTokenId)
            try await keyStore.removePendingTokenDelete(card.inboundTokenId)
        }
        try await keyStore.deleteDevice(card.deviceId)
    }
}
