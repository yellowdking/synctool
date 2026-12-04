import Foundation

internal struct ActiveRoomSession: Sendable {
    let roomId: String, pipeId: String, token: String
    var lastSeq: Int
    let hs: HandshakeResult
}

internal struct LocalPairBindBundle: Sendable {
    let payload: PairBindPayload, inboundTokenId: String, inboundTokenHash: String
}

extension SyncClient {
    // MARK: - Device Bind (Flow 1A / 1B)

    internal func initiateDeviceBindInternal(options: PairOptions) async throws -> DeviceCard {
        let st = try await ensureInitialized()
        var sess = try await runInitiatorHandshake(st: st, purpose: SyncHandshake.purposePair, options: options)
        var registeredTokenId = "", bindSucceeded = false
        defer { if !bindSucceeded && !registeredTokenId.isEmpty { let tokId = registeredTokenId; Task { await self.deleteRelayDepositTokenBestEffort(st: st, tokenId: tokId) } } }
        let localBind = try await buildLocalPairBind(st: st, labelOverride: options.label)
        registeredTokenId = localBind.inboundTokenId
        let ctA = try SyncHandshake.sealPairBind(sessionKey32: sess.hs.sessionKey, prk32: sess.hs.prk, th32: sess.hs.th, isInitiator: true, plaintext: try JSONEncoder().encode(localBind.payload))
        sess.lastSeq = try await postRoomMessage(roomId: sess.roomId, roomToken: sess.token, kind: "handshake", payload: try JSONEncoder().encode(PairBindWire(ct: SyncCrypto.b64uEncode(ctA))))
        let (peerMsg, _) = try await waitForPeerRoomMessage(roomId: sess.roomId, roomToken: sess.token, expectedFrom: "receiver", sinceSeq: sess.lastSeq)
        let peerBind = try await decodeAndOpenPeerPairBind(sess: sess, peerMsg: peerMsg, fromInitiator: false)
        let card = try await verifyAndSavePeerBind(st: st, peerBind: peerBind, inboundTokenId: localBind.inboundTokenId, inboundTokenHash: localBind.inboundTokenHash)
        bindSucceeded = true
        await closeRoomBestEffort(roomId: sess.roomId, roomToken: sess.token, reason: "completed")
        return card
    }

    internal func acceptDeviceBindInternal(pairInput: String, options: PairOptions) async throws -> DeviceCard {
        let st = try await ensureInitialized()
        let (roomId, oob) = try parseRoomInput(pairInput)
        let (joined, m1) = try await joinAndReadM1(roomId: roomId)
        guard m1.purpose == SyncHandshake.purposePair else { throw await burnError(roomId, joined.receiverToken, .errInvalidState, "room purpose is not pair") }
        var sess = try await runResponderHandshake(joined: joined, m1: m1, oobSecret: oob, onSASDisplay: options.onSASDisplay, onSASConfirm: options.onSASConfirm)
        var registeredTokenId = "", bindSucceeded = false
        defer { if !bindSucceeded && !registeredTokenId.isEmpty { let tokId = registeredTokenId; Task { await self.deleteRelayDepositTokenBestEffort(st: st, tokenId: tokId) } } }
        let (peerMsg, nextSeq) = try await waitForPeerRoomMessage(roomId: sess.roomId, roomToken: sess.token, expectedFrom: "sender", sinceSeq: sess.lastSeq)
        sess.lastSeq = nextSeq
        let peerBind = try await decodeAndOpenPeerPairBind(sess: sess, peerMsg: peerMsg, fromInitiator: true)
        try await verifyPeerBindCardOnly(peerBind: peerBind, roomId: sess.roomId, token: sess.token)
        let localBind = try await buildLocalPairBind(st: st, labelOverride: options.label)
        registeredTokenId = localBind.inboundTokenId
        let card = try await verifyAndSavePeerBind(st: st, peerBind: peerBind, inboundTokenId: localBind.inboundTokenId, inboundTokenHash: localBind.inboundTokenHash)
        let ctB = try SyncHandshake.sealPairBind(sessionKey32: sess.hs.sessionKey, prk32: sess.hs.prk, th32: sess.hs.th, isInitiator: false, plaintext: try JSONEncoder().encode(localBind.payload))
        _ = try await postRoomMessage(roomId: sess.roomId, roomToken: sess.token, kind: "handshake", payload: try JSONEncoder().encode(PairBindWire(ct: SyncCrypto.b64uEncode(ctB))))
        bindSucceeded = true
        return card
    }

    // MARK: - Flow 1A / 1B Handshakes (`ST-P0-1` Responder Fail-Closed SAS Gate)

    internal func runInitiatorHandshake(st: InitializedState, purpose: String, options: PairOptions) async throws -> ActiveRoomSession {
        let mode = options.mode == 0 ? SyncHandshake.modeQrOob : options.mode
        guard mode == SyncHandshake.modeQrOob || mode == SyncHandshake.modeCommitSas else { throw SyncError(code: .errBadRequest, message: "invalid handshake mode (use 1 or 2)") }
        let roomId = try Crockford.generateRoomId(), (ephASk, ephAPub) = try SyncCrypto.x25519Generate()
        let nA = try SyncCrypto.randomBytes(SyncHandshake.hsNonceSize)
        let oob = mode == SyncHandshake.modeQrOob ? try SyncCrypto.randomBytes(SyncHandshake.oobSecretSize) : Data()
        let commitA = mode == SyncHandshake.modeCommitSas ? try SyncHandshake.computeCommitA(purpose: purpose, roomId: roomId, eAPub: ephAPub, nA: nA) : Data()
        let m1 = mode == SyncHandshake.modeQrOob
            ? HsM1Wire(mode: mode, purpose: purpose, eA: SyncCrypto.b64uEncode(ephAPub), nA: SyncCrypto.b64uEncode(nA), commitA: nil)
            : HsM1Wire(mode: mode, purpose: purpose, eA: nil, nA: nil, commitA: SyncCrypto.b64uEncode(commitA))
        let created = try await createRoom(roomId: roomId, ttlSec: options.ttlSec, initialMsg: try JSONEncoder().encode(m1))
        let sTok = created.senderToken
        var lastSeq = created.seq
        let offer = PairOffer(version: 1, roomId: roomId, mode: mode, purpose: purpose, endpoint: options.includeRelay ? transport.profile.endpoint : "", spkiPins: options.includeRelay ? transport.profile.resolvedPins : [], expiresAt: created.expiresAt, oobSecret: oob, accessKey: options.includeRelay ? transport.profile.accessKey : "")
        do { try await options.onOfferReady?(OfferReadyInfo(roomId: roomId, displayCode: try Crockford.formatRoomId(roomId), mode: mode, purpose: purpose, pairUri: try SyncUri.formatPairUri(offer), expiresAt: created.expiresAt)) }
        catch { await closeRoomBestEffort(roomId: roomId, roomToken: sTok, reason: "cancelled"); throw error }

        let (m2Wire, seqAfterM2) = try await waitOrCancelRoom(roomId: roomId, token: sTok, expectedFrom: "receiver", sinceSeq: lastSeq); lastSeq = seqAfterM2
        let m2 = try await decodeM2OrBurn(roomId: roomId, token: sTok, expectedMode: mode, m2Wire: m2Wire)
        let pubB = try await decodeExactOrBurn(roomId: roomId, token: sTok, b64u: m2.eB, expectedLen: 32, errMsg: "invalid M2 e_b")
        let nB = try await decodeExactOrBurn(roomId: roomId, token: sTok, b64u: m2.nB, expectedLen: SyncHandshake.hsNonceSize, errMsg: "invalid M2 n_b")
        let hs: HandshakeResult
        if mode == SyncHandshake.modeQrOob {
            do { hs = try SyncHandshake.deriveQrOobSession(purpose: purpose, roomId: roomId, localPriv32: ephASk, remotePub32: pubB, eAPub: ephAPub, nA: nA, eBPub: pubB, nB: nB, oobSecret: oob) }
            catch { await closeRoomBestEffort(roomId: roomId, roomToken: sTok, reason: "verify_failed"); throw (error as? SyncError) ?? SyncError(code: .errCryptoHandshakeFailed, message: "derive qr_oob session failed") }
            guard let macB = try? SyncCrypto.b64uDecode(m2.macB ?? ""), (try? SyncHandshake.verifyMac(expected32: hs.macB, got: macB)) != nil else { throw await burnError(roomId, sTok, .errSasMismatch, "M2 mac_b verification failed") }
            lastSeq = try await postRoomMessage(roomId: roomId, roomToken: sTok, kind: "handshake", payload: try JSONEncoder().encode(HsM3Wire(mode: mode, eA: nil, nA: nil, macA: SyncCrypto.b64uEncode(hs.macA))))
        } else {
            do { hs = try SyncHandshake.deriveSasSession(purpose: purpose, roomId: roomId, localPriv32: ephASk, remotePub32: pubB, commitA: commitA, eAPub: ephAPub, nA: nA, eBPub: pubB, nB: nB) }
            catch { await closeRoomBestEffort(roomId: roomId, roomToken: sTok, reason: "verify_failed"); throw (error as? SyncError) ?? SyncError(code: .errCryptoHandshakeFailed, message: "derive sas session failed") }
            lastSeq = try await postRoomMessage(roomId: roomId, roomToken: sTok, kind: "handshake", payload: try JSONEncoder().encode(HsM3Wire(mode: mode, eA: SyncCrypto.b64uEncode(ephAPub), nA: SyncCrypto.b64uEncode(nA), macA: SyncCrypto.b64uEncode(hs.macA))))
            let (m4Wire, seqAfterM4) = try await waitOrCancelRoom(roomId: roomId, token: sTok, expectedFrom: "receiver", sinceSeq: lastSeq); lastSeq = seqAfterM4
            guard let m4Raw = try? SyncCrypto.b64uDecode(m4Wire.msgB64), let m4 = try? JSONDecoder().decode(HsM4Wire.self, from: m4Raw), m4.protoV == 1 && m4.mode == mode else { throw await burnError(roomId, sTok, .errCryptoHandshakeFailed, "invalid M4 payload") }
            guard let macB = try? SyncCrypto.b64uDecode(m4.macB), (try? SyncHandshake.verifyMac(expected32: hs.macB, got: macB)) != nil else { throw await burnError(roomId, sTok, .errSasMismatch, "M4 mac_b verification failed") }
            guard let sasInputCb = options.onSASInput else { throw await burnError(roomId, sTok, .errSasMismatch, "mode=2 requires onSASInput callback", reason: "cancelled") }
            var matched = false
            for _ in 0..<3 {
                let entered: String
                do { entered = try await sasInputCb() }
                catch is CancellationError { throw await burnError(roomId, sTok, .errCancelled, "SAS input cancelled", reason: "cancelled") }
                catch { throw await burnError(roomId, sTok, .errSasMismatch, "SAS verification rejected", reason: "rejected") }
                if (try? SyncHandshake.verifySas(expected6Digits: hs.sasCode, entered: entered)) != nil { matched = true; break }
            }
            guard matched else { throw await burnError(roomId, sTok, .errSasMismatch, "SAS mismatch — room burned") }
        }
        return ActiveRoomSession(roomId: roomId, pipeId: created.pipeId, token: sTok, lastSeq: lastSeq, hs: hs)
    }

    internal func runResponderHandshake(joined: RoomJoinResp, m1: HsM1Wire, oobSecret: Data, onSASDisplay: (@Sendable (String) -> Void)?, onSASConfirm: (@Sendable (String) async throws -> Bool)?) async throws -> ActiveRoomSession {
        let roomId = joined.roomId, token = joined.receiverToken, mode = m1.mode, purpose = m1.purpose
        var lastSeq = joined.seq
        guard mode == SyncHandshake.modeQrOob || mode == SyncHandshake.modeCommitSas else { throw await burnError(roomId, token, .errCryptoHandshakeFailed, "unsupported handshake mode \(mode)") }
        if mode == SyncHandshake.modeCommitSas && onSASConfirm == nil {
            throw await burnError(roomId, token, .errSasMismatch, "mode=2 responder requires mandatory onSASConfirm callback — room burned", retryable: false)
        }
        let (ephBSk, ephBPub) = try SyncCrypto.x25519Generate(), nB = try SyncCrypto.randomBytes(SyncHandshake.hsNonceSize)
        let hs: HandshakeResult
        if mode == SyncHandshake.modeQrOob {
            guard oobSecret.count == SyncHandshake.oobSecretSize else { throw await burnError(roomId, token, .errUriInvalid, "mode=1 requires 16B oob_secret") }
            let pubA = try await decodeExactOrBurn(roomId: roomId, token: token, b64u: m1.eA, expectedLen: 32, errMsg: "invalid M1 e_a")
            let nA = try await decodeExactOrBurn(roomId: roomId, token: token, b64u: m1.nA, expectedLen: SyncHandshake.hsNonceSize, errMsg: "invalid M1 n_a")
            do { hs = try SyncHandshake.deriveQrOobSession(purpose: purpose, roomId: roomId, localPriv32: ephBSk, remotePub32: pubA, eAPub: pubA, nA: nA, eBPub: ephBPub, nB: nB, oobSecret: oobSecret) }
            catch { await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: "verify_failed"); throw (error as? SyncError) ?? SyncError(code: .errCryptoHandshakeFailed, message: "derive qr_oob session failed") }
            lastSeq = try await postRoomMessage(roomId: roomId, roomToken: token, kind: "handshake", payload: try JSONEncoder().encode(HsM2Wire(mode: mode, eB: SyncCrypto.b64uEncode(ephBPub), nB: SyncCrypto.b64uEncode(nB), macB: SyncCrypto.b64uEncode(hs.macB))))
            let (m3Wire, seqAfterM3) = try await waitOrCancelRoom(roomId: roomId, token: token, expectedFrom: "sender", sinceSeq: lastSeq); lastSeq = seqAfterM3
            guard let m3Raw = try? SyncCrypto.b64uDecode(m3Wire.msgB64), let m3 = try? JSONDecoder().decode(HsM3Wire.self, from: m3Raw), m3.protoV == 1 && m3.mode == mode else { throw await burnError(roomId, token, .errCryptoHandshakeFailed, "invalid M3 payload") }
            guard let macA = try? SyncCrypto.b64uDecode(m3.macA), (try? SyncHandshake.verifyMac(expected32: hs.macA, got: macA)) != nil else { throw await burnError(roomId, token, .errSasMismatch, "M3 mac_a verification failed") }
        } else {
            let commitA = try await decodeExactOrBurn(roomId: roomId, token: token, b64u: m1.commitA, expectedLen: 32, errMsg: "invalid M1 commit_a")
            lastSeq = try await postRoomMessage(roomId: roomId, roomToken: token, kind: "handshake", payload: try JSONEncoder().encode(HsM2Wire(mode: mode, eB: SyncCrypto.b64uEncode(ephBPub), nB: SyncCrypto.b64uEncode(nB), macB: nil)))
            let (m3Wire, seqAfterM3) = try await waitOrCancelRoom(roomId: roomId, token: token, expectedFrom: "sender", sinceSeq: lastSeq); lastSeq = seqAfterM3
            guard let m3Raw = try? SyncCrypto.b64uDecode(m3Wire.msgB64), let m3 = try? JSONDecoder().decode(HsM3Wire.self, from: m3Raw), m3.protoV == 1 && m3.mode == mode else { throw await burnError(roomId, token, .errCryptoHandshakeFailed, "invalid M3 payload") }
            let pubA = try await decodeExactOrBurn(roomId: roomId, token: token, b64u: m3.eA, expectedLen: 32, errMsg: "invalid M3 e_a")
            let nA = try await decodeExactOrBurn(roomId: roomId, token: token, b64u: m3.nA, expectedLen: SyncHandshake.hsNonceSize, errMsg: "invalid M3 n_a")
            let macA = try await decodeExactOrBurn(roomId: roomId, token: token, b64u: m3.macA, expectedLen: 32, errMsg: "invalid M3 mac_a")
            do { hs = try SyncHandshake.deriveSasSession(purpose: purpose, roomId: roomId, localPriv32: ephBSk, remotePub32: pubA, commitA: commitA, eAPub: pubA, nA: nA, eBPub: ephBPub, nB: nB) }
            catch { await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: "verify_failed"); throw (error as? SyncError) ?? SyncError(code: .errCryptoHandshakeFailed, message: "derive sas session failed") }
            guard (try? SyncHandshake.verifyMac(expected32: hs.macA, got: macA)) != nil else { throw await burnError(roomId, token, .errSasMismatch, "M3 mac_a mismatch — room burned") }
            lastSeq = try await postRoomMessage(roomId: roomId, roomToken: token, kind: "handshake", payload: try JSONEncoder().encode(HsM4Wire(mode: mode, macB: SyncCrypto.b64uEncode(hs.macB))))
            onSASDisplay?(hs.sasCode)
            guard let cb = onSASConfirm else { throw await burnError(roomId, token, .errSasMismatch, "mode=2 responder requires mandatory onSASConfirm callback — room burned", retryable: false) }
            let approved: Bool
            do { approved = try await cb(hs.sasCode) }
            catch is CancellationError { throw await burnError(roomId, token, .errCancelled, "SAS confirmation cancelled", reason: "cancelled") }
            catch { approved = false }
            guard approved else { throw await burnError(roomId, token, .errSasMismatch, "responder rejected SAS confirmation — room burned", retryable: false) }
        }
        return ActiveRoomSession(roomId: roomId, pipeId: joined.pipeId, token: token, lastSeq: lastSeq, hs: hs)
    }

    private func waitOrCancelRoom(roomId: String, token: String, expectedFrom: String, sinceSeq: Int) async throws -> (RoomMessageWire, Int) {
        do { return try await waitForPeerRoomMessage(roomId: roomId, roomToken: token, expectedFrom: expectedFrom, sinceSeq: sinceSeq) }
        catch let se as SyncError where se.code == .errCancelled { await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: "cancelled"); throw se }
        catch is CancellationError { throw await burnError(roomId, token, .errCancelled, "operation cancelled", reason: "cancelled") }
    }

    private func decodeM2OrBurn(roomId: String, token: String, expectedMode: Int, m2Wire: RoomMessageWire) async throws -> HsM2Wire {
        guard let raw = try? SyncCrypto.b64uDecode(m2Wire.msgB64) else { throw await burnError(roomId, token, .errCryptoHandshakeFailed, "invalid M2 payload") }
        if let probe = try? JSONDecoder().decode(RoomM1Probe.self, from: raw), probe.protoV > 1 {
            throw await burnError(roomId, token, .errUnsupportedVersion, "unsupported peer proto_v \(probe.protoV)", details: ["proto_v": "\(probe.protoV)", "supported_proto_v": "1"])
        }
        guard let m2 = try? JSONDecoder().decode(HsM2Wire.self, from: raw), m2.protoV == 1 && m2.mode == expectedMode else {
            throw await burnError(roomId, token, .errCryptoHandshakeFailed, "invalid M2 proto_v or mode")
        }
        return m2
    }

    private func decodeExactOrBurn(roomId: String, token: String, b64u: String?, expectedLen: Int, errMsg: String) async throws -> Data {
        guard let s = b64u, !s.isEmpty, let decoded = try? SyncCrypto.b64uDecode(s), decoded.count == expectedLen else { throw await burnError(roomId, token, .errCryptoHandshakeFailed, errMsg) }
        return decoded
    }

    // MARK: - PairBind Verification & Persistence

    private func buildLocalPairBind(st: InitializedState, labelOverride: String) async throws -> LocalPairBindBundle {
        let trimmed = labelOverride.trimmingCharacters(in: .whitespacesAndNewlines), label = trimmed.isEmpty ? st.deviceLabel : trimmed
        let issuedAt = Int64(Date().timeIntervalSince1970)
        let cardSig = try SyncCrypto.signDeviceCard(signSeed32: st.deviceKeys.sigSeed, kemPk32: st.deviceKeys.kemPk, issuedAt: issuedAt)
        let dcPayload = DeviceCardPayload(deviceId: st.deviceKeys.deviceId, signPk: SyncCrypto.b64uEncode(st.deviceKeys.sigPk), kemPk: SyncCrypto.b64uEncode(st.deviceKeys.kemPk), issuedAt: issuedAt, cardSig: SyncCrypto.b64uEncode(cardSig), label: label, platform: platform)
        let caps = try await capabilities()
        var inboundTokenId = "", inboundTokenHash = "", mbPayload: MailboxBindPayload?
        if caps.spool.enabled, try await syncMailboxInternal(st) {
            do {
                let (tokId, tokHash, rawTok) = try await registerPeerDepositToken(st: st)
                inboundTokenId = tokId; inboundTokenHash = tokHash
                mbPayload = MailboxBindPayload(relayOrigin: transport.profile.endpoint, mailboxId: st.mailboxKeys.mailboxId, depositToken: rawTok)
            } catch let se as SyncError where se.code == .errSpoolDisabled {}
        }
        return LocalPairBindBundle(payload: PairBindPayload(deviceCard: dcPayload, mailbox: mbPayload), inboundTokenId: inboundTokenId, inboundTokenHash: inboundTokenHash)
    }

    private func decodeAndOpenPeerPairBind(sess: ActiveRoomSession, peerMsg: RoomMessageWire, fromInitiator: Bool) async throws -> PairBindPayload {
        guard let raw = try? SyncCrypto.b64uDecode(peerMsg.msgB64), let pbWire = try? JSONDecoder().decode(PairBindWire.self, from: raw),
              pbWire.protoV == 1 && pbWire.op == "pair_bind", let ct = try? SyncCrypto.b64uDecode(pbWire.ct),
              let pt = try? SyncHandshake.openPairBind(sessionKey32: sess.hs.sessionKey, prk32: sess.hs.prk, th32: sess.hs.th, fromInitiator: fromInitiator, ciphertext: ct),
              let parsed = try? JSONDecoder().decode(PairBindPayload.self, from: pt) else {
            throw await burnError(sess.roomId, sess.token, .errCryptoDecryptFailed, "decode or decrypt peer pair_bind failed")
        }
        return parsed
    }

    private func verifyPeerBindCardOnly(peerBind: PairBindPayload, roomId: String, token: String) async throws {
        guard let signPk = try? SyncCrypto.b64uDecode(peerBind.deviceCard.signPk), let kemPk = try? SyncCrypto.b64uDecode(peerBind.deviceCard.kemPk),
              let cardSig = try? SyncCrypto.b64uDecode(peerBind.deviceCard.cardSig),
              (try? SyncCrypto.verifyDeviceCard(deviceId: peerBind.deviceCard.deviceId, signPk: signPk, kemPk: kemPk, issuedAt: peerBind.deviceCard.issuedAt, cardSig: cardSig)) != nil else {
            throw await burnError(roomId, token, .errCryptoSignatureInvalid, "peer DeviceCard signature invalid")
        }
    }

    private func verifyAndSavePeerBind(st: InitializedState, peerBind: PairBindPayload, inboundTokenId: String, inboundTokenHash: String) async throws -> DeviceCard {
        guard let signPk = try? SyncCrypto.b64uDecode(peerBind.deviceCard.signPk), let kemPk = try? SyncCrypto.b64uDecode(peerBind.deviceCard.kemPk),
              let cardSig = try? SyncCrypto.b64uDecode(peerBind.deviceCard.cardSig) else { throw SyncError(code: .errCryptoSignatureInvalid, message: "invalid peer DeviceCard encoding") }
        try SyncCrypto.verifyDeviceCard(deviceId: peerBind.deviceCard.deviceId, signPk: signPk, kemPk: kemPk, issuedAt: peerBind.deviceCard.issuedAt, cardSig: cardSig)
        var relayOrigin = transport.profile.endpoint, relayId = transport.profile.relayId, mailboxId = "", outboundDepositToken = ""
        if let mb = peerBind.mailbox {
            relayOrigin = mb.relayOrigin
            if let canon = try? SyncCrypto.canonicalRelayOrigin(mb.relayOrigin) { relayOrigin = canon; relayId = SyncCrypto.deriveRelayId(canon) }
            mailboxId = mb.mailboxId; outboundDepositToken = mb.depositToken
        }
        let cleanId = peerBind.deviceCard.deviceId.lowercased(), prevCard = try await keyStore.getDevice(cleanId)
        let card = DeviceCard(deviceId: cleanId, label: peerBind.deviceCard.label, platform: peerBind.deviceCard.platform ?? "", signPk: peerBind.deviceCard.signPk, kemPk: peerBind.deviceCard.kemPk, issuedAt: peerBind.deviceCard.issuedAt, cardSig: peerBind.deviceCard.cardSig, relayOrigin: relayOrigin, relayId: relayId, mailboxId: mailboxId, outboundDepositToken: outboundDepositToken, inboundTokenId: inboundTokenId, inboundTokenHash: inboundTokenHash, pairedAt: Int64(Date().timeIntervalSince1970), revoked: false)
        try await keyStore.putDevice(card)
        if let prev = prevCard, !prev.inboundTokenId.isEmpty, prev.inboundTokenId != inboundTokenId {
            do { try await deleteRelayDepositTokenStrict(st: st, tokenId: prev.inboundTokenId) } catch { try? await keyStore.addPendingTokenDelete(prev.inboundTokenId) }
        }
        return card
    }
}
