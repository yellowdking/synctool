import Foundation
import XCTest
@testable import SyncToolSDK

internal enum TestVec {
    static func resolveVectorsDir() throws -> URL {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let cand = dir.appendingPathComponent("spec/test-vectors", isDirectory: true)
            if FileManager.default.fileExists(atPath: cand.appendingPathComponent("01_seed_and_keys.json").path) {
                return cand
            }
            dir = dir.deletingLastPathComponent()
        }
        throw NSError(domain: "GoldenVectorsTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "spec/test-vectors not found"])
    }

    static func load(_ name: String) throws -> [String: Any] {
        let url = try resolveVectorsDir().appendingPathComponent(name)
        let data = try Data(contentsOf: url)
        guard let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NSError(domain: "GoldenVectorsTests", code: 2, userInfo: [NSLocalizedDescriptionKey: "invalid JSON in \(name)"])
        }
        return dict
    }

    static func s(_ d: [String: Any], _ k: String) -> String { (d[k] as? String) ?? "" }
    static func i(_ d: [String: Any], _ k: String) -> Int { (d[k] as? NSNumber)?.intValue ?? 0 }
    static func i64(_ d: [String: Any], _ k: String) -> Int64 { (d[k] as? NSNumber)?.int64Value ?? 0 }
    static func b(_ d: [String: Any], _ k: String) -> Bool { (d[k] as? NSNumber)?.boolValue ?? false }
    static func o(_ d: [String: Any], _ k: String) -> [String: Any] { (d[k] as? [String: Any]) ?? [:] }
    static func a(_ d: [String: Any], _ k: String) -> [[String: Any]] { (d[k] as? [[String: Any]]) ?? [] }

    static func detPatternBytes(_ n: Int) -> Data {
        var out = [UInt8](repeating: 0, count: n)
        for idx in 0..<n { out[idx] = UInt8((idx * 31 + 7) & 0xff) }
        return Data(out)
    }
}

final class GoldenVectorsTests: XCTestCase {
    func testVector01SeedAndKeys() throws {
        let vec = try TestVec.load("01_seed_and_keys.json")
        XCTAssertEqual("01_seed_and_keys", TestVec.s(vec, "vector"))
        XCTAssertEqual(1, TestVec.i(vec, "proto_v"))

        let seed = try SyncCrypto.hexDecode(TestVec.s(vec, "device_master_seed_hex"))
        let issuedAt = TestVec.i64(vec, "issued_at")
        let exp = TestVec.o(vec, "expected")

        let dk = try DeviceKeys.fromMasterSeed(seed)
        let canon = try SyncCrypto.canonicalRelayOrigin("HTTPS://Relay.Example.COM/")
        XCTAssertEqual(TestVec.s(vec, "canonical_relay_origin"), canon)

        let relayId = SyncCrypto.deriveRelayId(canon)
        let mk = try dk.deriveMailboxKeys(relayId: relayId)

        XCTAssertEqual(TestVec.s(exp, "master_prk_hex"), SyncCrypto.hexEncode(dk.masterPrk))
        XCTAssertEqual(TestVec.s(exp, "sign_seed_hex"), SyncCrypto.hexEncode(dk.sigSeed))
        XCTAssertEqual(TestVec.s(exp, "sign_pk_hex"), SyncCrypto.hexEncode(dk.sigPk))
        XCTAssertEqual(TestVec.s(exp, "sign_pk_b64u"), SyncCrypto.b64uEncode(dk.sigPk))
        XCTAssertEqual(TestVec.s(exp, "kem_sk_hex"), SyncCrypto.hexEncode(dk.kemSk))
        XCTAssertEqual(TestVec.s(exp, "kem_pk_hex"), SyncCrypto.hexEncode(dk.kemPk))
        XCTAssertEqual(TestVec.s(exp, "kem_pk_b64u"), SyncCrypto.b64uEncode(dk.kemPk))
        XCTAssertEqual(TestVec.s(exp, "local_meta_key_hex"), SyncCrypto.hexEncode(dk.localMetaKey))
        XCTAssertEqual(TestVec.s(exp, "device_id"), dk.deviceId)
        XCTAssertEqual(TestVec.s(exp, "relay_id"), relayId)
        XCTAssertEqual(TestVec.s(exp, "mailbox_auth_seed_hex"), SyncCrypto.hexEncode(mk.authSeed))
        XCTAssertEqual(TestVec.s(exp, "mailbox_auth_pk_hex"), SyncCrypto.hexEncode(mk.authPk))
        XCTAssertEqual(TestVec.s(exp, "mailbox_auth_pk_b64u"), SyncCrypto.b64uEncode(mk.authPk))
        XCTAssertEqual(TestVec.s(exp, "mailbox_id"), mk.mailboxId)

        let cardSigInput = try SyncCrypto.deviceCardSignInput(signPk: dk.sigPk, kemPk: dk.kemPk, issuedAt: issuedAt)
        XCTAssertEqual(TestVec.s(exp, "card_sig_input_hex"), SyncCrypto.hexEncode(cardSigInput))
        let goldenCardSig = try SyncCrypto.hexDecode(TestVec.s(exp, "card_sig_hex"))
        XCTAssertEqual(TestVec.s(exp, "card_sig_b64u"), SyncCrypto.b64uEncode(goldenCardSig))
        try SyncCrypto.verifyDeviceCard(deviceId: dk.deviceId, signPk: dk.sigPk, kemPk: dk.kemPk, issuedAt: issuedAt, cardSig: goldenCardSig)

        let liveCardSig = try SyncCrypto.signDeviceCard(signSeed32: dk.sigSeed, kemPk32: dk.kemPk, issuedAt: issuedAt)
        try SyncCrypto.verifyDeviceCard(deviceId: dk.deviceId, signPk: dk.sigPk, kemPk: dk.kemPk, issuedAt: issuedAt, cardSig: liveCardSig)

        XCTAssertEqual(TestVec.s(exp, "ed25519_pkcs8_der_hex"), SyncCrypto.hexEncode(try SyncCrypto.encodeEd25519Pkcs8(dk.sigSeed)))
        XCTAssertEqual(TestVec.s(exp, "x25519_pkcs8_der_hex"), SyncCrypto.hexEncode(try SyncCrypto.encodeX25519Pkcs8(dk.kemSk)))
        XCTAssertEqual(TestVec.s(exp, "ed25519_spki_der_hex"), SyncCrypto.hexEncode(try SyncCrypto.encodeEd25519Spki(dk.sigPk)))
        XCTAssertEqual(TestVec.s(exp, "x25519_spki_der_hex"), SyncCrypto.hexEncode(try SyncCrypto.encodeX25519Spki(dk.kemPk)))

        let neg = TestVec.o(vec, "negative_cases")
        XCTAssertThrowsError(try SyncCrypto.verifyDeviceCard(deviceId: TestVec.s(neg, "wrong_device_id"), signPk: dk.sigPk, kemPk: dk.kemPk, issuedAt: issuedAt, cardSig: goldenCardSig))
        XCTAssertThrowsError(try SyncCrypto.verifyDeviceCard(deviceId: dk.deviceId, signPk: dk.sigPk, kemPk: dk.kemPk, issuedAt: issuedAt, cardSig: try SyncCrypto.hexDecode(TestVec.s(neg, "tampered_sig_hex"))))
    }

    func testVector02RelayAuthSig() throws {
        let vec = try TestVec.load("02_relay_auth_sig.json")
        let accessKey = TestVec.s(vec, "access_key")
        XCTAssertEqual(TestVec.s(vec, "expected_relay_hmac_key_hex"), SyncCrypto.hexEncode(SyncCrypto.deriveRelayHmacKey(accessKey)))
        XCTAssertEqual(TestVec.s(vec, "deposit_token_sample_hash"), SyncCrypto.hashDepositToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        XCTAssertEqual(TestVec.s(vec, "upload_token_sample_hash"), SyncCrypto.hashUploadToken("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"))

        let cases = TestVec.a(vec, "cases")
        XCTAssertEqual(6, cases.count)
        for c in cases {
            let method = TestVec.s(c, "method"), path = TestVec.s(c, "path_and_raw_query"), ts = TestVec.s(c, "ts"), nonce = TestVec.s(c, "nonce")
            let bodyBind = TestVec.b(c, "is_stream")
                ? SyncCrypto.bodyBindingStream(TestVec.i64(c, "stream_content_length"))
                : SyncCrypto.bodyBindingControl(Data(TestVec.s(c, "raw_body_utf8").utf8))
            let extraBind = SyncCrypto.extraTokenBinding(depositToken: TestVec.s(c, "deposit_token"), uploadToken: TestVec.s(c, "upload_token"))
            let canon = SyncCrypto.buildCanonicalRequest(method: method, pathAndRawQuery: path, ts: ts, nonce: nonce, bodyBinding: bodyBind, extraTokenBinding: extraBind)
            let sigHex = SyncCrypto.signRelayRequest(accessKey: accessKey, method: method, pathAndRawQuery: path, ts: ts, nonce: nonce, bodyBinding: bodyBind, extraTokenBinding: extraBind)

            XCTAssertEqual(TestVec.s(c, "expected_body_binding"), bodyBind)
            XCTAssertEqual(TestVec.s(c, "expected_extra_token_binding"), extraBind)
            XCTAssertEqual(TestVec.s(c, "expected_canonical_req"), canon)
            XCTAssertEqual(TestVec.s(c, "expected_sig_hex"), sigHex)
            XCTAssertTrue(SyncCrypto.verifyRelayRequest(accessKey: accessKey, method: method, pathAndRawQuery: path, ts: ts, nonce: nonce, bodyBinding: bodyBind, extraTokenBinding: extraBind, sigHex: sigHex))
            XCTAssertFalse(SyncCrypto.verifyRelayRequest(accessKey: accessKey, method: method, pathAndRawQuery: path, ts: ts, nonce: nonce, bodyBinding: bodyBind, extraTokenBinding: extraBind, sigHex: sigHex.uppercased()))
        }

        let mb = TestVec.o(vec, "mailbox_sig_case")
        let mbSeed = try SyncCrypto.hexDecode(TestVec.s(mb, "mailbox_auth_seed_hex"))
        let mbPk = try SyncCrypto.ed25519PublicKeyFromSeed(mbSeed)
        XCTAssertEqual(TestVec.s(mb, "mailbox_auth_pk_b64u"), SyncCrypto.b64uEncode(mbPk))
        let mbId = TestVec.s(mb, "mailbox_id")
        XCTAssertEqual(mbId, try SyncCrypto.deriveMailboxId(mbPk))

        let mbMethod = TestVec.s(mb, "method"), mbPath = TestVec.s(mb, "path_and_raw_query"), mbTs = TestVec.s(mb, "ts"), mbNonce = TestVec.s(mb, "nonce")
        let mbBodyBind = SyncCrypto.bodyBindingControl(Data(TestVec.s(mb, "raw_body_utf8").utf8))
        let mbSigInput = SyncCrypto.buildMailboxSigInput(method: mbMethod, pathAndRawQuery: mbPath, mailboxId: mbId, ts: mbTs, nonce: mbNonce, bodyBinding: mbBodyBind)
        XCTAssertEqual(TestVec.s(mb, "expected_body_binding"), mbBodyBind)
        XCTAssertEqual(TestVec.s(mb, "expected_sig_input"), mbSigInput)
        XCTAssertTrue(SyncCrypto.verifyMailboxRequest(mailboxAuthPk32: mbPk, method: mbMethod, pathAndRawQuery: mbPath, mailboxId: mbId, ts: mbTs, nonce: mbNonce, bodyBinding: mbBodyBind, sigB64u: TestVec.s(mb, "expected_mailbox_sig_b64u")))
        let liveMbSig = try SyncCrypto.signMailboxRequest(mailboxAuthSeed32: mbSeed, method: mbMethod, pathAndRawQuery: mbPath, mailboxId: mbId, ts: mbTs, nonce: mbNonce, bodyBinding: mbBodyBind)
        XCTAssertTrue(SyncCrypto.verifyMailboxRequest(mailboxAuthPk32: mbPk, method: mbMethod, pathAndRawQuery: mbPath, mailboxId: mbId, ts: mbTs, nonce: mbNonce, bodyBinding: mbBodyBind, sigB64u: liveMbSig))

        let skew = TestVec.o(vec, "clock_skew_cases")
        let srvTs = TestVec.i64(skew, "server_ts"), maxSkew = TestVec.i64(skew, "max_skew_sec")
        for sc in TestVec.a(skew, "cases") {
            XCTAssertEqual(TestVec.b(sc, "expect_clock_skew_409"), abs(TestVec.i64(sc, "ts") - srvTs) > maxSkew)
        }
    }

    func testVector03HandshakeQrOob() throws {
        let vec = try TestVec.load("03_handshake_qr_oob.json")
        let roomId = TestVec.s(vec, "room_id"), purpose = TestVec.s(vec, "purpose")
        let eASk = try SyncCrypto.hexDecode(TestVec.s(vec, "e_a_sk_hex")), eBSk = try SyncCrypto.hexDecode(TestVec.s(vec, "e_b_sk_hex"))
        let nA = try SyncCrypto.hexDecode(TestVec.s(vec, "n_a_hex")), nB = try SyncCrypto.hexDecode(TestVec.s(vec, "n_b_hex"))
        let oob = try SyncCrypto.hexDecode(TestVec.s(vec, "oob_secret_hex"))

        let pubA = try SyncCrypto.x25519PublicKeyFromPrivate(eASk), pubB = try SyncCrypto.x25519PublicKeyFromPrivate(eBSk)
        XCTAssertEqual(TestVec.s(vec, "e_a_pk_hex"), SyncCrypto.hexEncode(pubA))
        XCTAssertEqual(TestVec.s(vec, "e_b_pk_hex"), SyncCrypto.hexEncode(pubB))

        let shared = try SyncCrypto.x25519DiffieHellman(sk32: eASk, peerPk32: pubB)
        let t1 = try SyncHandshake.buildQrTranscript(purpose: purpose, roomId: roomId, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB)
        XCTAssertEqual(154, t1.count)

        let resA = try SyncHandshake.deriveQrOobSession(purpose: purpose, roomId: roomId, localPriv32: eASk, remotePub32: pubB, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB, oobSecret: oob)
        let resB = try SyncHandshake.deriveQrOobSession(purpose: purpose, roomId: roomId, localPriv32: eBSk, remotePub32: pubA, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB, oobSecret: oob)
        XCTAssertEqual(resA, resB)

        let exp = TestVec.o(vec, "expected")
        XCTAssertEqual(TestVec.s(exp, "shared_hex"), SyncCrypto.hexEncode(shared))
        XCTAssertEqual(TestVec.s(exp, "transcript_1_hex"), SyncCrypto.hexEncode(t1))
        XCTAssertEqual(TestVec.s(exp, "th_hex"), SyncCrypto.hexEncode(resA.th))
        XCTAssertEqual(TestVec.s(exp, "prk_hex"), SyncCrypto.hexEncode(resA.prk))
        XCTAssertEqual(TestVec.s(exp, "session_key_hex"), SyncCrypto.hexEncode(resA.sessionKey))
        XCTAssertEqual(TestVec.s(exp, "confirm_key_a_hex"), SyncCrypto.hexEncode(resA.confirmKeyA))
        XCTAssertEqual(TestVec.s(exp, "confirm_key_b_hex"), SyncCrypto.hexEncode(resA.confirmKeyB))
        XCTAssertEqual(TestVec.s(exp, "mac_a_b64u"), SyncCrypto.b64uEncode(resA.macA))
        XCTAssertEqual(TestVec.s(exp, "mac_b_b64u"), SyncCrypto.b64uEncode(resA.macB))

        let p0Obj = TestVec.o(vec, "oneshot_part0")
        let (p0Key, p0Np) = try SyncHandshake.deriveOneshotPart0Keys(sessionKey32: resA.sessionKey, msgId16: try SyncCrypto.hexDecode(TestVec.s(p0Obj, "msg_id_hex")))
        XCTAssertEqual(TestVec.s(p0Obj, "expected_part0_key_hex"), SyncCrypto.hexEncode(p0Key))
        XCTAssertEqual(TestVec.s(p0Obj, "expected_part0_nonce_prefix_hex"), SyncCrypto.hexEncode(p0Np))

        let ctrlObj = TestVec.o(vec, "pipe_ctrl")
        let (ctrlKey, ctrlNp) = try SyncHandshake.derivePipeCtrlKeys(th32: resA.th, sessionKey32: resA.sessionKey)
        XCTAssertEqual(TestVec.s(ctrlObj, "expected_ctrl_key_hex"), SyncCrypto.hexEncode(ctrlKey))
        XCTAssertEqual(TestVec.s(ctrlObj, "expected_ctrl_np_hex"), SyncCrypto.hexEncode(ctrlNp))
        for f in TestVec.a(ctrlObj, "frames") {
            let seq = TestVec.i64(f, "ctrl_seq"), ptUtf8 = TestVec.s(f, "plaintext_utf8")
            let aad = try SyncHandshake.buildPipeCtrlAad(th32: resA.th, ctrlSeq: UInt32(seq))
            XCTAssertEqual(57, aad.count)
            XCTAssertEqual(TestVec.s(f, "expected_aad_hex"), SyncCrypto.hexEncode(aad))
            let ct = try SyncHandshake.sealPipeCtrl(ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, th32: resA.th, ctrlSeq: UInt32(seq), plaintext: Data(ptUtf8.utf8))
            XCTAssertEqual(TestVec.s(f, "expected_ct_b64u"), SyncCrypto.b64uEncode(ct))
            let opened = try SyncHandshake.openPipeCtrlVerified(ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, th32: resB.th, ctrlSeq: seq, fromInitiator: (seq % 2 == 0), lastSeenSeq: -1, ciphertext: ct)
            XCTAssertEqual(ptUtf8, String(decoding: opened, as: UTF8.self))
        }

        let pbObj = TestVec.o(vec, "pair_bind")
        let resPair = try SyncHandshake.deriveQrOobSession(purpose: TestVec.s(pbObj, "purpose"), roomId: roomId, localPriv32: eASk, remotePub32: pubB, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB, oobSecret: oob)
        let (na, nb) = try SyncHandshake.derivePairBindNonces(prk32: resPair.prk)
        XCTAssertEqual(TestVec.s(pbObj, "expected_th_hex"), SyncCrypto.hexEncode(resPair.th))
        XCTAssertEqual(TestVec.s(pbObj, "expected_prk_hex"), SyncCrypto.hexEncode(resPair.prk))
        XCTAssertEqual(TestVec.s(pbObj, "expected_session_key_hex"), SyncCrypto.hexEncode(resPair.sessionKey))
        XCTAssertEqual(TestVec.s(pbObj, "expected_pair_nonce_a_hex"), SyncCrypto.hexEncode(na))
        XCTAssertEqual(TestVec.s(pbObj, "expected_pair_nonce_b_hex"), SyncCrypto.hexEncode(nb))

        let ptA = TestVec.s(pbObj, "plaintext_a_utf8"), ptB = TestVec.s(pbObj, "plaintext_b_utf8")
        let ctA = try SyncHandshake.sealPairBind(sessionKey32: resPair.sessionKey, prk32: resPair.prk, th32: resPair.th, isInitiator: true, plaintext: Data(ptA.utf8))
        let ctB = try SyncHandshake.sealPairBind(sessionKey32: resPair.sessionKey, prk32: resPair.prk, th32: resPair.th, isInitiator: false, plaintext: Data(ptB.utf8))
        XCTAssertEqual(TestVec.s(pbObj, "expected_ct_a_b64u"), SyncCrypto.b64uEncode(ctA))
        XCTAssertEqual(TestVec.s(pbObj, "expected_ct_b_b64u"), SyncCrypto.b64uEncode(ctB))
        XCTAssertEqual(ptA, String(decoding: try SyncHandshake.openPairBind(sessionKey32: resPair.sessionKey, prk32: resPair.prk, th32: resPair.th, fromInitiator: true, ciphertext: ctA), as: UTF8.self))
        XCTAssertEqual(ptB, String(decoding: try SyncHandshake.openPairBind(sessionKey32: resPair.sessionKey, prk32: resPair.prk, th32: resPair.th, fromInitiator: false, ciphertext: ctB), as: UTF8.self))

        let neg = TestVec.o(vec, "negative_cases")
        let resWrong = try SyncHandshake.deriveQrOobSession(purpose: purpose, roomId: roomId, localPriv32: eBSk, remotePub32: pubA, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB, oobSecret: try SyncCrypto.hexDecode(TestVec.s(neg, "wrong_oob_secret_hex")))
        XCTAssertThrowsError(try SyncHandshake.verifyMac(expected32: resA.macB, got: resWrong.macB))
        XCTAssertThrowsError(try SyncCrypto.x25519DiffieHellman(sk32: eASk, peerPk32: try SyncCrypto.hexDecode(TestVec.s(neg, "low_order_all_zero_pk_hex"))))
    }

    func testVector04HandshakeCommitSas() throws {
        let vec = try TestVec.load("04_handshake_commit_sas.json")
        let roomId = TestVec.s(vec, "room_id"), purpose = TestVec.s(vec, "purpose")
        let eASk = try SyncCrypto.hexDecode(TestVec.s(vec, "e_a_sk_hex")), eBSk = try SyncCrypto.hexDecode(TestVec.s(vec, "e_b_sk_hex"))
        let nA = try SyncCrypto.hexDecode(TestVec.s(vec, "n_a_hex")), nB = try SyncCrypto.hexDecode(TestVec.s(vec, "n_b_hex"))
        let pubA = try SyncCrypto.x25519PublicKeyFromPrivate(eASk), pubB = try SyncCrypto.x25519PublicKeyFromPrivate(eBSk)
        XCTAssertEqual(TestVec.s(vec, "e_a_pk_hex"), SyncCrypto.hexEncode(pubA))
        XCTAssertEqual(TestVec.s(vec, "e_b_pk_hex"), SyncCrypto.hexEncode(pubB))

        let commitA = try SyncHandshake.computeCommitA(purpose: purpose, roomId: roomId, eAPub: pubA, nA: nA)
        let t2 = try SyncHandshake.buildSasTranscript(purpose: purpose, roomId: roomId, commitA: commitA, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB)
        XCTAssertEqual(187, t2.count)

        let resA = try SyncHandshake.deriveSasSession(purpose: purpose, roomId: roomId, localPriv32: eASk, remotePub32: pubB, commitA: commitA, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB)
        let resB = try SyncHandshake.deriveSasSession(purpose: purpose, roomId: roomId, localPriv32: eBSk, remotePub32: pubA, commitA: commitA, eAPub: pubA, nA: nA, eBPub: pubB, nB: nB)
        XCTAssertEqual(resA, resB)
        XCTAssertEqual("001807", resA.sasStr)

        let exp = TestVec.o(vec, "expected")
        XCTAssertEqual(TestVec.s(exp, "commit_a_hex"), SyncCrypto.hexEncode(commitA))
        XCTAssertEqual(TestVec.s(exp, "commit_a_b64u"), SyncCrypto.b64uEncode(commitA))
        XCTAssertEqual(TestVec.s(exp, "transcript_2_hex"), SyncCrypto.hexEncode(t2))
        XCTAssertEqual(TestVec.s(exp, "th_hex"), SyncCrypto.hexEncode(resA.th))
        XCTAssertEqual(TestVec.s(exp, "prk_hex"), SyncCrypto.hexEncode(resA.prk))
        XCTAssertEqual(TestVec.s(exp, "session_key_hex"), SyncCrypto.hexEncode(resA.sessionKey))
        XCTAssertEqual(TestVec.s(exp, "sas_bytes_hex"), SyncCrypto.hexEncode(resA.sasBytes))
        XCTAssertEqual(TestVec.i(exp, "sas_int"), resA.sasInt)
        XCTAssertEqual(TestVec.s(exp, "sas_str"), resA.sasStr)
        XCTAssertEqual(TestVec.s(exp, "confirm_key_a_hex"), SyncCrypto.hexEncode(resA.confirmKeyA))
        XCTAssertEqual(TestVec.s(exp, "confirm_key_b_hex"), SyncCrypto.hexEncode(resA.confirmKeyB))
        XCTAssertEqual(TestVec.s(exp, "mac_a_b64u"), SyncCrypto.b64uEncode(resA.macA))
        XCTAssertEqual(TestVec.s(exp, "mac_b_b64u"), SyncCrypto.b64uEncode(resA.macB))

        let (ctrlKey, ctrlNp) = try SyncHandshake.derivePipeCtrlKeys(th32: resA.th, sessionKey32: resA.sessionKey)
        XCTAssertEqual(TestVec.s(exp, "pipe_ctrl_key_hex"), SyncCrypto.hexEncode(ctrlKey))
        XCTAssertEqual(TestVec.s(exp, "pipe_ctrl_np_hex"), SyncCrypto.hexEncode(ctrlNp))
        let ctrlCt = try SyncHandshake.sealPipeCtrl(ctrlKey32: ctrlKey, ctrlNp7: ctrlNp, th32: resA.th, ctrlSeq: 0, plaintext: Data(TestVec.s(exp, "pipe_ctrl_seq0_pt_utf8").utf8))
        XCTAssertEqual(TestVec.s(exp, "pipe_ctrl_seq0_ct_b64u"), SyncCrypto.b64uEncode(ctrlCt))

        let tamperedEa = try SyncCrypto.hexDecode(TestVec.s(TestVec.o(vec, "negative_cases"), "tampered_e_a_pk_hex"))
        XCTAssertThrowsError(try SyncHandshake.verifyCommitA(purpose: purpose, roomId: roomId, eAPub: tamperedEa, nA: nA, commitA: commitA))
    }
}
