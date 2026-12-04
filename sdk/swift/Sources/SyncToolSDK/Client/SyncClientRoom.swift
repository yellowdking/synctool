import Foundation

extension SyncClient {
    internal func burnError(_ roomId: String, _ token: String, _ code: ErrorCode, _ msg: String, reason: String = "verify_failed", retryable: Bool? = nil, details: [String: String] = [:]) async -> SyncError {
        await closeRoomBestEffort(roomId: roomId, roomToken: token, reason: reason)
        return SyncError(code: code, message: msg, retryable: retryable, details: details)
    }

    // MARK: - Room Signaling, SSE & Long-Poll Fallback

    internal func createRoom(roomId: String, ttlSec: Int, initialMsg: Data?) async throws -> RoomCreateResp {
        let req = RoomCreateReq(roomId: roomId, ttlSec: ttlSec <= 0 ? 300 : ttlSec, initialMsgB64: (initialMsg?.isEmpty == false) ? SyncCrypto.b64uEncode(initialMsg!) : nil)
        let resp = try await transport.doControl(method: "POST", pathAndQuery: "/v1/rooms", jsonBodyBytes: try JSONEncoder().encode(req))
        return try JSONDecoder().decode(RoomCreateResp.self, from: resp.body)
    }

    internal func joinRoom(roomId: String) async throws -> RoomJoinResp {
        let resp = try await transport.doControl(method: "POST", pathAndQuery: "/v1/rooms/\(roomId)/join", jsonBodyBytes: Data("{}".utf8))
        return try JSONDecoder().decode(RoomJoinResp.self, from: resp.body)
    }

    internal func postRoomMessage(roomId: String, roomToken: String, kind: String, payload: Data) async throws -> Int {
        let req = RoomPostMsgReq(kind: kind, msgB64: SyncCrypto.b64uEncode(payload))
        let resp = try await transport.doControl(method: "POST", pathAndQuery: "/v1/rooms/\(roomId)/messages", jsonBodyBytes: try JSONEncoder().encode(req), opts: RequestAuthOptions(roomToken: roomToken))
        return (try? JSONDecoder().decode(RoomPostMsgResp.self, from: resp.body).seq) ?? 0
    }

    internal func closeRoomBestEffort(roomId: String, roomToken: String, reason: String) async {
        guard !roomId.isEmpty && !roomToken.isEmpty else { return }
        let tr = self.transport
        await Task.detached {
            guard let body = try? JSONEncoder().encode(RoomCloseReq(reason: reason)) else { return }
            _ = try? await tr.doControl(method: "POST", pathAndQuery: "/v1/rooms/\(roomId)/close", jsonBodyBytes: body, opts: RequestAuthOptions(roomToken: roomToken))
        }.value
    }

    internal func waitForPeerRoomMessage(roomId: String, roomToken: String, expectedFrom: String, sinceSeq: Int) async throws -> (RoomMessageWire, Int) {
        var curSince = sinceSeq, usePoll = false, backoffMs: UInt64 = 250
        while true {
            try Task.checkCancellation()
            if !usePoll {
                let path = "/v1/rooms/\(roomId)/events?since=\(curSince)&mode=sse", started = DispatchTime.now().uptimeNanoseconds
                var gotReconnect = false
                do {
                    for try await ev in transport.sseEvents(pathAndQuery: path, opts: RequestAuthOptions(roomToken: roomToken)) {
                        switch ev.event {
                        case "message":
                            if let d = ev.data.data(using: .utf8), let m = try? JSONDecoder().decode(RoomMessageWire.self, from: d) {
                                if m.seq > curSince { curSince = m.seq }
                                if m.from == expectedFrom { return (m, curSince) }
                            }
                        case "burned": throw SyncError(code: .errRoomBurned, message: "room burned by peer", httpStatus: 410)
                        case "closed": throw SyncError(code: .errNotFound, message: "room closed by peer", httpStatus: 404)
                        case "reconnect": gotReconnect = true
                        default: break
                        }
                        if gotReconnect { break }
                    }
                } catch is CancellationError { throw SyncError(code: .errCancelled, message: "operation cancelled") }
                catch let se as SyncError {
                    if se.isAuthError || se.isSecurityAlert || se.isVersionMismatch || se.code == .errRoomBurned || se.code == .errNotFound || se.code == .errCancelled || !se.retryable { throw se }
                    usePoll = true; try await sleepRetryAfter(se, defaultMs: backoffMs); backoffMs = min(backoffMs * 2, 5_000); continue
                }
                if gotReconnect { backoffMs = 250; continue }
                if (DispatchTime.now().uptimeNanoseconds - started) < 1_000_000_000 {
                    usePoll = true; try await Task.sleep(nanoseconds: backoffMs * 1_000_000); backoffMs = min(backoffMs * 2, 5_000)
                }
                continue
            }
            let resp: RawHttpResponse
            do { resp = try await transport.doControl(method: "GET", pathAndQuery: "/v1/rooms/\(roomId)/events?since=\(curSince)&mode=poll&wait_sec=20", opts: RequestAuthOptions(roomToken: roomToken)) }
            catch let se as SyncError {
                if se.isAuthError || se.isSecurityAlert || se.isVersionMismatch || se.code == .errRoomBurned || se.code == .errNotFound || !se.retryable { throw se }
                try await sleepRetryAfter(se, defaultMs: backoffMs); backoffMs = min(backoffMs * 2, 5_000); continue
            }
            backoffMs = 250
            guard let pr = try? JSONDecoder().decode(RoomPollResp.self, from: resp.body) else { throw SyncError(code: .errBadRequest, message: "decode room poll failed", httpStatus: resp.statusCode) }
            for m in pr.messages {
                if m.seq > curSince { curSince = m.seq }
                if m.from == expectedFrom { return (m, curSince) }
            }
            if pr.state == "burned" { throw SyncError(code: .errRoomBurned, message: "room burned: \(pr.reason)", httpStatus: 410) }
            if pr.state == "closed" { throw SyncError(code: .errNotFound, message: "room closed: \(pr.reason)", httpStatus: 404) }
        }
    }

    internal func sleepRetryAfter(_ se: SyncError, defaultMs: UInt64) async throws {
        let waitMs = (se.retryAfterSec.flatMap { $0 > 0 ? min(UInt64($0) * 1_000, 15_000) : nil }) ?? defaultMs
        try await Task.sleep(nanoseconds: waitMs * 1_000_000)
    }

    internal func parseRoomInput(_ pairInput: String) throws -> (String, Data) {
        let trimmed = pairInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("synctool://") { let offer = try SyncUri.parsePairUri(trimmed); return (offer.roomId, offer.oobSecret) }
        return (try Crockford.normalizeRoomId(trimmed), Data())
    }

    internal func joinAndReadRawM1(roomId: String) async throws -> (RoomJoinResp, Data) {
        var joined = try await joinRoom(roomId: roomId)
        if joined.messages.isEmpty {
            let (m1Wire, nextSeq) = try await waitForPeerRoomMessage(roomId: roomId, roomToken: joined.receiverToken, expectedFrom: "sender", sinceSeq: joined.seq)
            joined.seq = nextSeq; joined.messages = [m1Wire]
        }
        guard let rawM1 = try? SyncCrypto.b64uDecode(joined.messages[0].msgB64) else { throw await burnError(roomId, joined.receiverToken, .errCryptoHandshakeFailed, "decode M1 base64url failed") }
        return (joined, rawM1)
    }

    internal func joinAndReadM1(roomId: String) async throws -> (RoomJoinResp, HsM1Wire) {
        let (joined, rawM1) = try await joinAndReadRawM1(roomId: roomId)
        if let probe = try? JSONDecoder().decode(RoomM1Probe.self, from: rawM1), probe.protoV > 1 {
            throw await burnError(roomId, joined.receiverToken, .errUnsupportedVersion, "unsupported M1 proto_v \(probe.protoV)", details: ["proto_v": "\(probe.protoV)", "supported_proto_v": "1"])
        }
        guard let m1 = try? JSONDecoder().decode(HsM1Wire.self, from: rawM1) else { throw await burnError(roomId, joined.receiverToken, .errCryptoHandshakeFailed, "invalid M1 json") }
        guard m1.protoV == 1 else { throw await burnError(roomId, joined.receiverToken, .errCryptoHandshakeFailed, "invalid M1 proto_v") }
        return (joined, m1)
    }
}
