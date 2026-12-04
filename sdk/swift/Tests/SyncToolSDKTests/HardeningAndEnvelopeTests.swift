import Foundation
import XCTest
@testable import SyncToolSDK

final class HardeningAndEnvelopeTests: XCTestCase {
    func testVector05Paired0RttEnvelope() throws {
        let vec = try TestVec.load("05_paired_0rtt_envelope.json")
        let senderDk = try DeviceKeys.fromMasterSeed(SyncCrypto.hexDecode(TestVec.s(vec, "sender_master_seed_hex")))
        let recipDk = try DeviceKeys.fromMasterSeed(SyncCrypto.hexDecode(TestVec.s(vec, "recipient_master_seed_hex")))
        let ephSk = try SyncCrypto.hexDecode(TestVec.s(vec, "ephemeral_sk_hex"))
        let msgId = try SyncCrypto.hexDecode(TestVec.s(vec, "msg_id_hex"))
        let createdAt = TestVec.i64(vec, "created_at")
        let manifestSha = SyncCrypto.sha256(Data(TestVec.s(vec, "manifest_utf8").utf8))
        XCTAssertEqual(TestVec.s(vec, "manifest_sha256_hex"), SyncCrypto.hexEncode(manifestSha))

        let exp = TestVec.o(vec, "expected")
        let fixedSenderSig = try SyncCrypto.b64uDecode(TestVec.s(exp, "sender_sig_b64u"))
        let sealed = try SyncSealedHeader.seal0RttHeaderDeterministic(
            senderKeys: senderDk, ephemeralSk32: ephSk, msgIdRaw16: msgId, recipientIdRaw16: recipDk.deviceIdRaw,
            recipientKemPub32: recipDk.kemPk, createdAt: createdAt, manifestSha256: manifestSha, testFixedSenderSig: fixedSenderSig
        )
        XCTAssertEqual(208, sealed.sealedHeader.count)
        let sealedB64 = SyncCrypto.b64uEncode(sealed.sealedHeader)
        XCTAssertEqual(278, sealedB64.count)
        XCTAssertEqual(TestVec.s(exp, "sender_device_id"), senderDk.deviceId)
        XCTAssertEqual(TestVec.s(exp, "sender_sign_pk_b64u"), SyncCrypto.b64uEncode(senderDk.sigPk))
        XCTAssertEqual(TestVec.s(exp, "recipient_device_id"), recipDk.deviceId)
        XCTAssertEqual(TestVec.s(exp, "recipient_kem_pk_b64u"), SyncCrypto.b64uEncode(recipDk.kemPk))

        let clearHdr = Data(sealed.sealedHeader.prefix(SyncSealedHeader.clearHeaderSize))
        let sigInput = try SyncSealedHeader.buildZeroRttSigInput(clearHeader56: clearHdr, senderIdRaw16: senderDk.deviceIdRaw, recipientIdRaw16: recipDk.deviceIdRaw, createdAt: createdAt, manifestSha256: manifestSha)
        XCTAssertEqual(149, sigInput.count)
        XCTAssertEqual(TestVec.s(exp, "clear_header_hex"), SyncCrypto.hexEncode(clearHdr))
        XCTAssertEqual(TestVec.s(exp, "sig_input_hex"), SyncCrypto.hexEncode(sigInput))
        XCTAssertEqual(TestVec.s(exp, "sealed_header_hex"), SyncCrypto.hexEncode(sealed.sealedHeader))
        XCTAssertEqual(TestVec.s(exp, "sealed_header_b64u"), sealedB64)
        XCTAssertEqual(TestVec.s(exp, "part0_key_hex"), SyncCrypto.hexEncode(sealed.part0Key))
        XCTAssertEqual(TestVec.s(exp, "part0_nonce_prefix_hex"), SyncCrypto.hexEncode(sealed.part0NoncePrefix))

        let opened = try SyncSealedHeader.open0RttHeader(recipientKeys: recipDk, sealedHeader: sealed.sealedHeader) { $0 == senderDk.deviceId ? senderDk.sigPk : nil }
        XCTAssertEqual(TestVec.s(exp, "sender_sig_b64u"), SyncCrypto.b64uEncode(opened.senderSig))
        XCTAssertEqual(sealed.part0Key, opened.part0Key)

        // Live CryptoKit randomized-nonce sign -> open roundtrip
        let liveSealed = try SyncSealedHeader.seal0RttHeaderDeterministic(
            senderKeys: senderDk, ephemeralSk32: ephSk, msgIdRaw16: msgId, recipientIdRaw16: recipDk.deviceIdRaw,
            recipientKemPub32: recipDk.kemPk, createdAt: createdAt, manifestSha256: manifestSha
        )
        let liveOpened = try SyncSealedHeader.open0RttHeader(recipientKeys: recipDk, sealedHeader: liveSealed.sealedHeader) { $0 == senderDk.deviceId ? senderDk.sigPk : nil }
        XCTAssertEqual(sealed.part0Key, liveOpened.part0Key)

        let directAck = try SyncSealedHeader.computeDirectAckMac(part0Key32: sealed.part0Key, msgIdRaw16: msgId)
        XCTAssertEqual(TestVec.s(exp, "direct_ack_mac_b64u"), SyncCrypto.b64uEncode(directAck))
        try SyncSealedHeader.verifyDirectAckMac(part0Key32: sealed.part0Key, msgIdRaw16: msgId, gotMac: directAck)

        let neg = TestVec.o(vec, "negative_cases")
        XCTAssertThrowsError(try SyncSealedHeader.open0RttHeader(recipientKeys: recipDk, sealedHeader: SyncCrypto.b64uDecode(TestVec.s(neg, "tampered_clear_header_b64u"))) { _ in senderDk.sigPk })
        let wrongRecip = try DeviceKeys.fromMasterSeed(SyncCrypto.hexDecode(TestVec.s(neg, "wrong_recipient_master_seed_hex")))
        XCTAssertThrowsError(try SyncSealedHeader.open0RttHeader(recipientKeys: wrongRecip, sealedHeader: sealed.sealedHeader) { _ in senderDk.sigPk })
        XCTAssertThrowsError(try SyncSealedHeader.verifyDirectAckMac(part0Key32: sealed.part0Key, msgIdRaw16: msgId, gotMac: SyncCrypto.b64uDecode(TestVec.s(neg, "tampered_direct_ack_mac_b64u"))))
    }

    func testVector06StreamAeadAndPadding() throws {
        let vec = try TestVec.load("06_stream_aead_and_padding.json")
        for c in TestVec.a(TestVec.o(vec, "manifest_padding"), "cases") {
            let raw = TestVec.detPatternBytes(TestVec.i(c, "raw_len"))
            let padded = try StreamCipher.padManifest4K(raw)
            XCTAssertEqual(TestVec.i(c, "expected_padded_len"), padded.count)
            XCTAssertEqual(TestVec.s(c, "expected_padded_sha256"), SyncCrypto.hexEncode(SyncCrypto.sha256(padded)))
            XCTAssertEqual(TestVec.s(c, "expected_prefix_16_hex"), SyncCrypto.hexEncode(Data(padded.prefix(16))))
            XCTAssertEqual(raw, try StreamCipher.unpadManifest4K(padded))
        }
        XCTAssertThrowsError(try StreamCipher.unpadManifest4K(Data(count: 4096)))
        var dirtyTail = try StreamCipher.padManifest4K(TestVec.detPatternBytes(1))
        dirtyTail[dirtyTail.count - 1] = 0x01
        XCTAssertThrowsError(try StreamCipher.unpadManifest4K(dirtyTail))
        XCTAssertThrowsError(try StreamCipher.unpadManifest4K(Data(count: 4095)))
        var overPadded = try StreamCipher.padManifest4K(TestVec.detPatternBytes(10))
        overPadded.append(Data(count: 4096))
        XCTAssertThrowsError(try StreamCipher.unpadManifest4K(overPadded))

        let stObj = TestVec.o(vec, "stream_aead")
        let msgId = try SyncCrypto.hexDecode(TestVec.s(stObj, "msg_id_hex")), partId = TestVec.i(stObj, "part_id")
        let (encKey, noncePfx) = try StreamCipher.deriveBlobPartKeys(msgIdRaw16: msgId, partId: partId, blobKey32: try SyncCrypto.hexDecode(TestVec.s(stObj, "blob_key_hex")))
        XCTAssertEqual(TestVec.s(stObj, "expected_enc_key_hex"), SyncCrypto.hexEncode(encKey))
        XCTAssertEqual(TestVec.s(stObj, "expected_nonce_prefix_hex"), SyncCrypto.hexEncode(noncePfx))

        for c in TestVec.a(stObj, "cases") {
            let name = TestVec.s(c, "name"), ptLen = TestVec.i(c, "plaintext_len"), pt = TestVec.detPatternBytes(ptLen)
            XCTAssertEqual(TestVec.s(c, "plaintext_sha256"), SyncCrypto.hexEncode(SyncCrypto.sha256(pt)))
            let totalBlocks = StreamCipher.totalBlocks(plaintextLen: Int64(ptLen))
            XCTAssertEqual(TestVec.i64(c, "expected_total_blocks"), Int64(totalBlocks))

            let firstPtLen = totalBlocks == 1 ? ptLen : StreamCipher.chunkPlaintextMax
            XCTAssertEqual(TestVec.s(c, "first_block_nonce_hex"), SyncCrypto.hexEncode(try StreamCipher.buildChunkNonce(noncePrefix7: noncePfx, blockIdx: 0, isFinal: totalBlocks == 1)))
            XCTAssertEqual(TestVec.s(c, "first_block_aad_hex"), SyncCrypto.hexEncode(try StreamCipher.buildChunkAad(msgIdRaw16: msgId, partId: partId, blockIdx: 0, isFinal: totalBlocks == 1, plaintextLen: firstPtLen)))

            let lastBlk = totalBlocks - 1
            let lastPtLen = ptLen == 0 ? 0 : (((ptLen - 1) % StreamCipher.chunkPlaintextMax) + 1)
            XCTAssertEqual(TestVec.s(c, "last_block_nonce_hex"), SyncCrypto.hexEncode(try StreamCipher.buildChunkNonce(noncePrefix7: noncePfx, blockIdx: lastBlk, isFinal: true)))
            XCTAssertEqual(TestVec.s(c, "last_block_aad_hex"), SyncCrypto.hexEncode(try StreamCipher.buildChunkAad(msgIdRaw16: msgId, partId: partId, blockIdx: lastBlk, isFinal: true, plaintextLen: lastPtLen)))

            let ctBytes = try StreamCipher.encryptPartData(pt, encKey32: encKey, noncePrefix7: noncePfx, msgIdRaw16: msgId, partId: partId)
            XCTAssertEqual(TestVec.i64(c, "expected_ciphertext_len"), Int64(ctBytes.count))
            XCTAssertEqual(TestVec.s(c, "expected_ciphertext_sha256"), SyncCrypto.hexEncode(SyncCrypto.sha256(ctBytes)))
            XCTAssertEqual(TestVec.i(c, "expected_nano_chunk_count"), StreamCipher.transportChunkCount(encryptedSize: Int64(ctBytes.count), blocksPerChunk: 4))
            XCTAssertEqual(TestVec.i(c, "expected_std_chunk_count"), StreamCipher.transportChunkCount(encryptedSize: Int64(ctBytes.count), blocksPerChunk: 16))
            if !TestVec.s(c, "ciphertext_hex").isEmpty { XCTAssertEqual(TestVec.s(c, "ciphertext_hex"), SyncCrypto.hexEncode(ctBytes)) }
            if !TestVec.s(c, "ciphertext_first_32_hex").isEmpty { XCTAssertEqual(TestVec.s(c, "ciphertext_first_32_hex"), SyncCrypto.hexEncode(Data(ctBytes.prefix(32)))) }
            if !TestVec.s(c, "ciphertext_last_32_hex").isEmpty { XCTAssertEqual(TestVec.s(c, "ciphertext_last_32_hex"), SyncCrypto.hexEncode(Data(ctBytes.suffix(32)))) }
            XCTAssertEqual(pt, try StreamCipher.decryptPartData(ctBytes, encKey32: encKey, noncePrefix7: noncePfx, msgIdRaw16: msgId, partId: partId))

            if name == "two_blocks_65537B" {
                XCTAssertThrowsError(try StreamCipher.decryptPartData(Data(ctBytes.prefix(StreamCipher.chunkCiphertextMax)), encKey32: encKey, noncePrefix7: noncePfx, msgIdRaw16: msgId, partId: partId))
                var tampered = [UInt8](ctBytes); tampered[tampered.count - 1] ^= 0x01
                XCTAssertThrowsError(try StreamCipher.decryptPartData(Data(tampered), encKey32: encKey, noncePrefix7: noncePfx, msgIdRaw16: msgId, partId: partId))
                XCTAssertThrowsError(try StreamCipher.decryptPartData(ctBytes, encKey32: encKey, noncePrefix7: noncePfx, msgIdRaw16: msgId, partId: 2))
            }
            if name == "multi_chunk_300000B" {
                var reordered = Data()
                let blkSz = StreamCipher.chunkCiphertextMax
                reordered.append(ctBytes[blkSz..<(2 * blkSz)])
                reordered.append(ctBytes[0..<blkSz])
                reordered.append(ctBytes[(2 * blkSz)...])
                XCTAssertThrowsError(try StreamCipher.decryptPartData(reordered, encKey32: encKey, noncePrefix7: noncePfx, msgIdRaw16: msgId, partId: partId))
            }
        }
    }

    func testVector07CrockfordRoomIdAndLuhnMod32() throws {
        let vec = try TestVec.load("07_crockford_room_id.json")
        XCTAssertEqual(Crockford.alphabet, TestVec.s(vec, "alphabet"))
        for c in TestVec.a(vec, "encode_decode_cases") {
            let raw = try SyncCrypto.hexDecode(TestVec.s(c, "raw_hex"))
            let canon = try Crockford.encodeRoomId(raw), disp = try Crockford.formatRoomId(canon)
            XCTAssertEqual(TestVec.s(c, "canonical"), canon)
            XCTAssertEqual(TestVec.s(c, "display"), disp)
            XCTAssertEqual(raw, try Crockford.decodeRoomId(disp))
            let withCheck = try Crockford.appendLuhnMod32(canon)
            XCTAssertEqual(9, withCheck.count)
            XCTAssertTrue(Crockford.verifyLuhnMod32(withCheck))
            let flipped = (withCheck.first == "0" ? "1" : "0") + String(withCheck.dropFirst())
            XCTAssertFalse(Crockford.verifyLuhnMod32(flipped))
        }
        for n in TestVec.a(vec, "normalize_cases") {
            XCTAssertEqual(TestVec.s(n, "expected"), try Crockford.normalizeRoomId(TestVec.s(n, "input")))
        }
        for inv in (vec["invalid_cases"] as? [String] ?? []) + ["K7M9P2\u{fb01}", "K7M9P2X\u{017f}", "K7M9P2X\u{212a}"] {
            XCTAssertThrowsError(try Crockford.normalizeRoomId(inv))
        }
    }

    func testCryptoEnvelopeAndX509DerHardening() async throws {
        // 1. All 9 RFC 7748 X25519 low-order points rejected with ERR_CRYPTO_HANDSHAKE_FAILED
        let (sk, _) = try SyncCrypto.x25519Generate()
        for h in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
        ] {
            XCTAssertThrowsError(try SyncCrypto.x25519DiffieHellman(sk32: sk, peerPk32: SyncCrypto.hexDecode(h))) { err in
                XCTAssertEqual(ErrorCode.errCryptoHandshakeFailed, (err as? SyncError)?.code)
            }
        }

        // 2. Ed25519 S + L malleability & small-order / non-canonical y >= p rejection
        let dk = try DeviceKeys.fromMasterSeed(Data(repeating: 0x11, count: 32))
        var malleable = [UInt8](try SyncCrypto.signDeviceCard(signSeed32: dk.sigSeed, kemPk32: dk.kemPk, issuedAt: 1_700_000_000))
        let orderLLE: [UInt8] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14] + [UInt8](repeating: 0, count: 15) + [0x10]
        var carry: UInt16 = 0
        for idx in 0..<32 {
            let sum = UInt16(malleable[32 + idx]) + UInt16(orderLLE[idx]) + carry
            malleable[32 + idx] = UInt8(sum & 0xff); carry = sum >> 8
        }
        XCTAssertThrowsError(try SyncCrypto.verifyDeviceCard(deviceId: dk.deviceId, signPk: dk.sigPk, kemPk: dk.kemPk, issuedAt: 1_700_000_000, cardSig: Data(malleable)))
        XCTAssertFalse(SyncCrypto.ed25519VerifyStrict(publicKey: try SyncCrypto.hexDecode("0100000000000000000000000000000000000000000000000000000000000000"), message: Data(count: 8), signature: Data(count: 64)))
        XCTAssertFalse(SyncCrypto.ed25519VerifyStrict(publicKey: try SyncCrypto.hexDecode("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), message: Data(count: 8), signature: Data(count: 64)))

        // 3. RFC 5952 IPv6 canonicalRelayOrigin, Multi-Pin SyncUri, Redact & sanitizeFilename
        XCTAssertEqual("http://[::1]:8080", try SyncCrypto.canonicalRelayOrigin("http://[0:0:0:0:0:0:0:1]:8080/"))
        XCTAssertEqual("http://[::ffff:127.0.0.1]:8080", try SyncCrypto.canonicalRelayOrigin("http://[::ffff:127.0.0.1]:8080"))
        XCTAssertEqual("https://[2001:db8::1]:8443", try SyncCrypto.canonicalRelayOrigin("https://[2001:0db8:0:0:0:0:0:1]:8443"))
        XCTAssertThrowsError(try SyncCrypto.canonicalRelayOrigin("https://admin:SUPER_SECRET@relay.example.com:443#k=TOP_SECRET")) { err in
            XCTAssertFalse("\(err)".contains("SECRET"))
        }

        let pin1 = String(repeating: "a", count: 64), pin2 = String(repeating: "b", count: 64)
        let relayUri = "synctool://relay?v=1&u=https%3A%2F%2F43.155.231.14%3A54843&pin=\(pin1.uppercased()),\(pin2)#k=\(String(repeating: "K", count: 43))"
        let parsedRelay = try SyncUri.parseRelayUri(relayUri)
        XCTAssertEqual([pin1, pin2], parsedRelay.spkiPins)
        XCTAssertFalse("\(parsedRelay)".contains("KKKKKKKK"))
        XCTAssertFalse(Redact.message("failed on \(relayUri)").contains("KKKKKKKK"))
        XCTAssertEqual("_CON.txt", ManifestCodec.sanitizeFilename("../../\u{202E}CON.txt"))

        // 4. ST-P0-2 sawFinal post-final block injection guard, RollingBlockDecryptor & non-zero startIndex Data slices
        let sc = try StreamCipher(encKey32: Data(repeating: 1, count: 32), noncePrefix7: Data(repeating: 2, count: 7), msgIdRaw16: Data(repeating: 3, count: 16), partId: 1)
        let malicious = try sc.sealBlockAt(blockIdx: 0, isFinal: true, plaintext: Data([0x42])) + sc.sealBlockAt(blockIdx: 1, isFinal: false, plaintext: Data(count: StreamCipher.chunkPlaintextMax))
        XCTAssertThrowsError(try StreamCipher.decryptChunkBuffer(cipher: sc, chunkBytes: malicious, startBlockIdx: 0, totalBlocks: 1, isLastTransportChunk: true, alreadySawFinal: false) { _ in })

        let pt70k = TestVec.detPatternBytes(70_000)
        let prefixedPt = Data([0xAA, 0xBB, 0xCC]) + pt70k
        let ptSlice = prefixedPt[3...]
        XCTAssertEqual(3, ptSlice.startIndex)
        let ct70k = try StreamCipher.encryptPartData(ptSlice, encKey32: sc.encKey, noncePrefix7: sc.noncePrefix, msgIdRaw16: sc.msgIdRaw, partId: 1)
        let prefixedCt = Data([0x11, 0x22]) + ct70k
        let ctSlice = prefixedCt[2...]
        XCTAssertEqual(2, ctSlice.startIndex)
        XCTAssertEqual(pt70k, try StreamCipher.decryptPartData(ctSlice, encKey32: sc.encKey, noncePrefix7: sc.noncePrefix, msgIdRaw16: sc.msgIdRaw, partId: 1))
        var rolled = Data()
        let rbd = RollingBlockDecryptor(cipher: sc, totalBlocks: 2) { rolled.append($0) }
        try rbd.feed(ctSlice)
        try rbd.finishTransportChunk()
        XCTAssertEqual(pt70k, rolled)

        // 5. X509SpkiExtractor DER SPKI, Validity & strict ASN.1 DER rejection
        let expectedSpki = try SyncCrypto.encodeEd25519Spki(dk.sigPk)
        func der(_ tag: UInt8, _ body: Data) -> Data {
            var out = Data([tag])
            if body.count < 128 { out.append(UInt8(body.count)) }
            else { out.append(contentsOf: [0x81, UInt8(body.count)]) }
            out.append(body); return out
        }
        let tbsBody = der(0xA0, der(0x02, Data([0x02]))) + der(0x02, Data([0x01])) + der(0x30, Data([0x06, 0x03, 0x2b, 0x65, 0x70]))
            + der(0x30, Data()) + der(0x30, der(0x17, Data("251127122000Z".utf8)) + der(0x18, Data("20271127122000.5Z".utf8)))
            + der(0x30, Data()) + expectedSpki
        let fakeCertDER = der(0x30, der(0x30, tbsBody) + der(0x30, Data([0x06, 0x03, 0x2b, 0x65, 0x70])) + der(0x03, Data([0x00])))
        let sliced = try X509SpkiExtractor.extractSpkiAndValidity(certDER: fakeCertDER)
        XCTAssertEqual(expectedSpki, sliced.spkiDER)
        XCTAssertEqual(1_764_246_000, sliced.notBeforeUnix)
        XCTAssertEqual(1_827_318_000, sliced.notAfterUnix)
        XCTAssertThrowsError(try X509SpkiExtractor.extractSpkiAndValidity(certDER: fakeCertDER + Data([0x00])))
        XCTAssertThrowsError(try X509SpkiExtractor.readTLV([0x30, 0x80, 0x00, 0x00], at: 0, limit: 4))
        XCTAssertThrowsError(try X509SpkiExtractor.readTLV([0x30, 0x81, 0x01, 0x00], at: 0, limit: 4))
        XCTAssertThrowsError(try X509SpkiExtractor.parseAsn1Time(tag: 0x17, bytes: Array("260230120000Z".utf8)))
        XCTAssertThrowsError(try X509SpkiExtractor.parseAsn1Time(tag: 0x18, bytes: Array("20271127122000.abcZ".utf8)))

        // 6. FileKeyStore LocalMetaKey cache roundtrip & bounded 65,536 seenMsgs cap
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("synctool-ks-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let fks = try FileKeyStore(directoryURL: tmpDir)
        let manifest = Manifest(msgId: "9f86d081884c7d659a2feaa0c55ad015", appId: "com.yellowdking.gravityssh", schema: "gravityssh.vault.v1", createdAt: 1_764_246_000, sender: SenderInfo(deviceId: dk.deviceId, label: "Mac"))
        try await fks.putCachedManifest(CachedManifestEntry(itemId: "itm_test", cachedAt: 1_764_246_000, expiresAt: 1_764_332_400, manifestSha256: String(repeating: "33", count: 32), manifest: manifest))
        let loaded = try await fks.getCachedManifest("itm_test")
        XCTAssertEqual(manifest.msgId, loaded?.manifest.msgId)

        var pState = PersistedKeyStoreState()
        let nowSec = Int64(Date().timeIntervalSince1970)
        for idx in 0..<(defaultSeenMsgMaxEntries + 4) {
            pState.markSeen(String(format: "%032x", idx), createdAt: nowSec + Int64(idx), seenAt: nowSec + Int64(idx))
        }
        XCTAssertEqual(defaultSeenMsgMaxEntries, pState.seenMsgs.count)
        XCTAssertGreaterThan(pState.replayWatermarkTs, 0)

        // 7. v1.0 client header, bounded server_ts, forward-compat probes, and SyncTransport.invalidate() lifecycle
        XCTAssertEqual("synctool-swift/1.0", SyncTransport.clientAgentHeader)
        XCTAssertNil(SyncTransport.extractBoundedServerTs(["server_ts": "1e30"]))
        XCTAssertEqual(1_764_246_000, SyncTransport.extractBoundedServerTs(["server_ts": "1764246000"]))
        XCTAssertEqual(2, try JSONDecoder().decode(RoomM1Probe.self, from: Data(#"{"proto_v":2}"#.utf8)).protoV)
        XCTAssertTrue(try JSONDecoder().decode(MailboxItemsResp.self, from: Data(#"{"items":null}"#.utf8)).items.isEmpty)
        XCTAssertTrue(SyncClient.isMailboxNotFoundError(SyncError(code: .errNotFound, details: ["scope": "mailbox"])))
        XCTAssertFalse(SyncClient.isMailboxNotFoundError(SyncError(code: .errNotFound, details: ["scope": "item"])))

        let tr = try SyncTransport(rawProfile: parsedRelay)
        tr.invalidate()
        do {
            _ = try await tr.doControl(method: "GET", pathAndQuery: "/v1/ping")
            XCTFail("Expected closed SyncTransport to fail with ERR_CANCELLED")
        } catch let se as SyncError {
            XCTAssertEqual(.errCancelled, se.code)
        }
    }
}
