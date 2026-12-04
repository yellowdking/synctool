import Foundation

extension SyncClient {
    // MARK: - Mode A One-Shot & Direct Pipe Transfers

    internal func startOneShotSendInternal(parcel: ParcelInput, options: PairOptions) async throws -> SendResult {
        let st = try await ensureInitialized(), caps = try await capabilities()
        let bpc = caps.streaming.blocksPerChunk > 0 ? caps.streaming.blocksPerChunk : 16
        let prep = try prepareParcel(st: st, input: parcel, blocksPerChunk: bpc)
        var sess = try await runInitiatorHandshake(st: st, purpose: SyncHandshake.purposeOneshot, options: options)
        let (p0Key, p0Np) = try SyncHandshake.deriveOneshotPart0Keys(sessionKey32: sess.hs.sessionKey, msgId16: prep.msgIdRaw)
        let (ctrlKey, ctrlNp) = try SyncHandshake.derivePipeCtrlKeys(th32: sess.hs.th, sessionKey32: sess.hs.sessionKey)
        let startCt = try SyncHandshake.sealPipeCtrl(ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, th32: sess.hs.th, ctrlSeq: 0, plaintext: try JSONEncoder().encode(PipeStartPayload(msgId: prep.msgId, blocksPerChunk: bpc, parts: prep.parts)))
        sess.lastSeq = try await postRoomMessage(roomId: sess.roomId, roomToken: sess.token, kind: "control", payload: try JSONEncoder().encode(PipeCtrlWire(ctrlSeq: 0, ct: SyncCrypto.b64uEncode(startCt))))
        do { try await uploadAllPipeParts(pipeId: sess.pipeId, senderToken: sess.token, prep: prep, p0Key: p0Key, p0Np: p0Np, blocksPerChunk: bpc, onProgress: options.onProgress) }
        catch { await closeRoomBestEffort(roomId: sess.roomId, roomToken: sess.token, reason: "cancelled"); throw error }
        let (ackWire, _) = try await waitForPeerRoomMessage(roomId: sess.roomId, roomToken: sess.token, expectedFrom: "receiver", sinceSeq: sess.lastSeq)
        try await verifyOneshotPipeAck(sess: sess, ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, ackWire: ackWire, expectedMsgId: prep.msgId)
        await closeRoomBestEffort(roomId: sess.roomId, roomToken: sess.token, reason: "completed")
        return SendResult(mode: DeliveryMode.pipe, msgId: prep.msgId, roomId: sess.roomId, totalBytes: prep.totalEnc)
    }

    internal func receiveFromRoomInternal(pairInput: String, options: ReceiveOptions, handler: (@Sendable (ReceivedParcel) async throws -> Void)?) async throws -> ReceivedParcel {
        let st = try await ensureInitialized()
        let (roomId, oob) = try parseRoomInput(pairInput)
        let (joined, rawM1) = try await joinAndReadRawM1(roomId: roomId)
        let tok = joined.receiverToken
        guard let probe = try? JSONDecoder().decode(RoomM1Probe.self, from: rawM1) else { throw await burnError(roomId, tok, .errCryptoHandshakeFailed, "invalid room M1 frame") }
        if probe.protoV > 1 { throw await burnError(roomId, tok, .errUnsupportedVersion, "unsupported room M1 proto_v \(probe.protoV)", details: ["proto_v": "\(probe.protoV)", "supported_proto_v": "1"]) }
        guard probe.protoV == 1 else { throw await burnError(roomId, tok, .errCryptoHandshakeFailed, "invalid room M1 proto_v") }
        if probe.mode == SyncHandshake.modeDirect && probe.purpose == SyncHandshake.purposeDirect {
            guard let initPayload = try? JSONDecoder().decode(DirectRoomInitPayload.self, from: rawM1) else { throw await burnError(roomId, tok, .errCryptoHandshakeFailed, "invalid direct M1 payload") }
            return try await receiveDirectJoined(st: st, joined: joined, initPayload: initPayload, options: options, handler: handler)
        }
        guard let m1 = try? JSONDecoder().decode(HsM1Wire.self, from: rawM1) else { throw await burnError(roomId, tok, .errCryptoHandshakeFailed, "invalid handshake M1") }
        guard m1.purpose == SyncHandshake.purposeOneshot else { throw await burnError(roomId, tok, .errInvalidState, "unexpected room purpose for receive") }
        return try await receiveOneShotJoined(st: st, joined: joined, m1: m1, oob: oob, options: options, handler: handler)
    }

    private func verifyOneshotPipeAck(sess: ActiveRoomSession, ctrlKey32: Data, ctrlNp7: Data, ackWire: RoomMessageWire, expectedMsgId: String) async throws {
        guard let raw = try? SyncCrypto.b64uDecode(ackWire.msgB64), let cw = try? JSONDecoder().decode(PipeCtrlWire.self, from: raw),
              let ct = try? SyncCrypto.b64uDecode(cw.ct),
              let ptAck = try? SyncHandshake.openPipeCtrlVerified(ctrlKey32: ctrlKey32, ctrlNp7: ctrlNp7, th32: sess.hs.th, ctrlSeq: cw.ctrlSeq, fromInitiator: false, lastSeenSeq: -1, ciphertext: ct),
              let ack = try? JSONDecoder().decode(PipeAckPayload.self, from: ptAck), ack.op == "pipe_ack" && ack.msgId == expectedMsgId else {
            throw await burnError(sess.roomId, sess.token, .errCryptoDecryptFailed, "invalid or unauthenticated pipe_ack")
        }
    }

    private func receiveOneShotJoined(st: InitializedState, joined: RoomJoinResp, m1: HsM1Wire, oob: Data, options: ReceiveOptions, handler: (@Sendable (ReceivedParcel) async throws -> Void)?) async throws -> ReceivedParcel {
        var sess = try await runResponderHandshake(joined: joined, m1: m1, oobSecret: oob, onSASDisplay: options.onSASDisplay, onSASConfirm: options.onSASConfirm)
        let (ctrlKey, ctrlNp) = try SyncHandshake.derivePipeCtrlKeys(th32: sess.hs.th, sessionKey32: sess.hs.sessionKey)
        let (startWire, nextSeq) = try await waitForPeerRoomMessage(roomId: sess.roomId, roomToken: sess.token, expectedFrom: "sender", sinceSeq: sess.lastSeq); sess.lastSeq = nextSeq
        guard let raw = try? SyncCrypto.b64uDecode(startWire.msgB64), let cw = try? JSONDecoder().decode(PipeCtrlWire.self, from: raw),
              let ct = try? SyncCrypto.b64uDecode(cw.ct),
              let ptStart = try? SyncHandshake.openPipeCtrlVerified(ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, th32: sess.hs.th, ctrlSeq: cw.ctrlSeq, fromInitiator: true, lastSeenSeq: -1, ciphertext: ct),
              let startCmd = try? JSONDecoder().decode(PipeStartPayload.self, from: ptStart) else {
            throw await burnError(sess.roomId, sess.token, .errCryptoDecryptFailed, "decrypt pipe_start failed")
        }
        guard startCmd.op == "pipe_start" && SyncCrypto.isLowerHex(startCmd.msgId, count: 32), let msgIdRaw = try? SyncCrypto.hexDecode(startCmd.msgId) else {
            throw await burnError(sess.roomId, sess.token, .errManifestInvalid, "invalid pipe_start payload")
        }
        let (p0Key, p0Np) = try SyncHandshake.deriveOneshotPart0Keys(sessionKey32: sess.hs.sessionKey, msgId16: msgIdRaw)
        let parcel: ReceivedParcel
        do { parcel = try await downloadAndDeliverPipeParcel(st: st, pipeId: sess.pipeId, recvToken: sess.token, msgIdRaw16: msgIdRaw, msgIdHex: startCmd.msgId, p0Key32: p0Key, p0Np7: p0Np, opened: nil, parts: startCmd.parts, options: options, handler: handler) }
        catch { await closeRoomBestEffort(roomId: sess.roomId, roomToken: sess.token, reason: "cancelled"); throw error }
        let ackCt = try SyncHandshake.sealPipeCtrl(ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, th32: sess.hs.th, ctrlSeq: 1, plaintext: try JSONEncoder().encode(PipeAckPayload(msgId: startCmd.msgId)))
        _ = try await postRoomMessage(roomId: sess.roomId, roomToken: sess.token, kind: "control", payload: try JSONEncoder().encode(PipeCtrlWire(ctrlSeq: 1, ct: SyncCrypto.b64uEncode(ackCt))))
        return parcel
    }

    private func receiveDirectJoined(st: InitializedState, joined: RoomJoinResp, initPayload: DirectRoomInitPayload, options: ReceiveOptions, handler: (@Sendable (ReceivedParcel) async throws -> Void)?) async throws -> ReceivedParcel {
        let roomId = joined.roomId, token = joined.receiverToken
        guard let hdrBytes = try? SyncCrypto.b64uDecode(initPayload.sealedHeader), hdrBytes.count == SyncSealedHeader.sealedHeaderSize else {
            throw await burnError(roomId, token, .errCryptoSignatureInvalid, "invalid direct sealed_header")
        }
        let opened: OpenedSealedHeader
        do { opened = try await openAndVerifySealedHeader(st: st, hdrBytes: hdrBytes) } catch { await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: "verify_failed"); throw error }
        try claimInFlightMsgId(opened.msgId); defer { releaseInFlightMsgId(opened.msgId) }
        let parcel: ReceivedParcel
        do { parcel = try await downloadAndDeliverPipeParcel(st: st, pipeId: joined.pipeId, recvToken: token, msgIdRaw16: opened.msgIdRaw, msgIdHex: opened.msgId, p0Key32: opened.part0Key, p0Np7: opened.part0NoncePrefix, opened: opened, parts: initPayload.parts, options: options, handler: handler) }
        catch let se as SyncError { await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: (se.isSecurityAlert || se.isAuthError) ? "verify_failed" : "cancelled"); throw se }
        catch { await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: "cancelled"); throw error }
        try await keyStore.markSeenMsgId(opened.msgId, createdAt: opened.createdAt, seenAt: Int64(Date().timeIntervalSince1970))
        let ackMac = try SyncSealedHeader.computeDirectAckMac(part0Key32: opened.part0Key, msgIdRaw16: opened.msgIdRaw)
        _ = try await postRoomMessage(roomId: roomId, roomToken: token, kind: "control", payload: try JSONEncoder().encode(PipeAckPayload(msgId: opened.msgId, ackMac: SyncCrypto.b64uEncode(ackMac))))
        return parcel
    }

    internal func sendDirectViaPipe(prep: PreparedParcel, sealedB64: String, p0Key: Data, p0Np: Data, blocksPerChunk: Int, options: SendOptions) async throws -> SendResult {
        let roomId = try Crockford.generateRoomId()
        let created = try await createRoom(roomId: roomId, ttlSec: options.ttlSec, initialMsg: try JSONEncoder().encode(DirectRoomInitPayload(sealedHeader: sealedB64, blocksPerChunk: blocksPerChunk, parts: prep.parts)))
        let offer = PairOffer(version: 1, roomId: roomId, mode: SyncHandshake.modeDirect, purpose: SyncHandshake.purposeDirect, endpoint: options.includeRelay ? transport.profile.endpoint : "", spkiPins: options.includeRelay ? transport.profile.resolvedPins : [], expiresAt: created.expiresAt, accessKey: options.includeRelay ? transport.profile.accessKey : "")
        do {
            try await options.onOfferReady?(OfferReadyInfo(roomId: roomId, displayCode: try Crockford.formatRoomId(roomId), mode: SyncHandshake.modeDirect, purpose: SyncHandshake.purposeDirect, pairUri: try SyncUri.formatPairUri(offer), expiresAt: created.expiresAt))
            try await uploadAllPipeParts(pipeId: created.pipeId, senderToken: created.senderToken, prep: prep, p0Key: p0Key, p0Np: p0Np, blocksPerChunk: blocksPerChunk, onProgress: options.onProgress)
        } catch { await closeRoomBestEffort(roomId: roomId, roomToken: created.senderToken, reason: "cancelled"); throw error }
        let (ackWire, _) = try await waitForPeerRoomMessage(roomId: roomId, roomToken: created.senderToken, expectedFrom: "receiver", sinceSeq: created.seq)
        guard let raw = try? SyncCrypto.b64uDecode(ackWire.msgB64), let ack = try? JSONDecoder().decode(PipeAckPayload.self, from: raw),
              ack.op == "pipe_ack" && ack.msgId == prep.msgId, let macB64 = ack.ackMac, let macBytes = try? SyncCrypto.b64uDecode(macB64),
              (try? SyncSealedHeader.verifyDirectAckMac(part0Key32: p0Key, msgIdRaw16: prep.msgIdRaw, gotMac: macBytes)) != nil else {
            throw await burnError(roomId, created.senderToken, .errCryptoSignatureInvalid, "direct pipe_ack MAC verification failed")
        }
        await closeRoomBestEffort(roomId: roomId, roomToken: created.senderToken, reason: "completed")
        return SendResult(mode: DeliveryMode.pipe, msgId: prep.msgId, roomId: roomId, totalBytes: prep.totalEnc)
    }

    private func withPipeRetry<T>(partId: Int, txIdx: Int, op: () async throws -> T) async throws -> T {
        let maxRetries = (partId == 0 && txIdx == 0) ? 6 : 2
        var retries = 0
        while true {
            try Task.checkCancellation()
            do { return try await op() }
            catch let se as SyncError where se.code == .errPipePeerTimeout && retries < maxRetries { retries += 1; try await Task.sleep(nanoseconds: 50_000_000) }
        }
    }

    internal func uploadAllPipeParts(pipeId: String, senderToken: String, prep: PreparedParcel, p0Key: Data, p0Np: Data, blocksPerChunk: Int, onProgress: (@Sendable (TransferEvent) -> Void)?) async throws {
        try await uploadAllParcelParts(mode: DeliveryMode.pipe, prep: prep, p0Key: p0Key, p0Np: p0Np, blocksPerChunk: blocksPerChunk, onProgress: onProgress) { partId, txIdx, chunkData in
            _ = try await self.withPipeRetry(partId: partId, txIdx: txIdx) {
                try await self.transport.doStreamUpload(method: "PUT", pathAndQuery: "/v1/pipe/\(pipeId)/parts/\(partId)/chunks/\(txIdx)", chunkData: chunkData, opts: RequestAuthOptions(roomToken: senderToken))
            }
        }
    }

    internal func fetchPipeChunkData(pipeId: String, recvToken: String, partId: Int, txIdx: Int) async throws -> Data {
        try await withPipeRetry(partId: partId, txIdx: txIdx) {
            try await self.transport.fetchChunkData(pathAndQuery: "/v1/pipe/\(pipeId)/parts/\(partId)/chunks/\(txIdx)", opts: RequestAuthOptions(roomToken: recvToken))
        }
    }

    private func downloadAndDeliverPipeParcel(st: InitializedState, pipeId: String, recvToken: String, msgIdRaw16: Data, msgIdHex: String, p0Key32: Data, p0Np7: Data, opened: OpenedSealedHeader?, parts: [PartLayout], options: ReceiveOptions, handler: (@Sendable (ReceivedParcel) async throws -> Void)?) async throws -> ReceivedParcel {
        var partMap: [Int: PartLayout] = [:]; for p in parts { partMap[p.partId] = p }
        guard partMap.count == parts.count, let p0Layout = partMap[0], p0Layout.chunkCount > 0 else { throw SyncError(code: .errManifestInvalid, message: "invalid or duplicate pipe part layouts") }
        let totalBytes = parts.reduce(Int64(0)) { $0 + $1.totalBytes }
        let (manifest, _) = try await pullAndVerifyManifest(msgIdRaw16: msgIdRaw16, msgIdHex: msgIdHex, p0Key32: p0Key32, p0Np7: p0Np7, p0Layout: p0Layout, opened: opened) { txIdx in
            try await self.fetchPipeChunkData(pipeId: pipeId, recvToken: recvToken, partId: 0, txIdx: txIdx)
        }
        guard parts.count == 1 + manifest.blobs.count else { throw SyncError(code: .errManifestInvalid, message: "pipe parts count mismatch") }
        if let wantApp = options.appId, !wantApp.isEmpty, manifest.appId != wantApp { throw SyncError(code: .errManifestInvalid, message: "parcel app_id \(manifest.appId) does not match expected \(wantApp)") }
        let blobs = try await pullAndVerifyBlobs(st: st, itemId: "", expiresAt: 0, msgIdRaw16: msgIdRaw16, manifest: manifest, partMap: partMap, totalBytes: totalBytes, initialDoneBytes: p0Layout.totalBytes, mode: DeliveryMode.pipe, onProgress: options.onProgress) { partId, txIdx in
            try await self.fetchPipeChunkData(pipeId: pipeId, recvToken: recvToken, partId: partId, txIdx: txIdx)
        }
        let parcel = ReceivedParcel(manifest: manifest, blobs: blobs)
        if let h = handler { try await h(parcel) }
        return parcel
    }
}
