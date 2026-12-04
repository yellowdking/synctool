package com.yellowdking.synctool.crypto

import com.yellowdking.synctool.envelope.ManifestCodec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.longOrNull
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class GoldenVectorsTest {

    private fun resolveVectorsDir(): File {
        val candidates = listOf(
            File("../../spec/test-vectors"),
            File("../spec/test-vectors"),
            File("spec/test-vectors"),
        )
        for (cand in candidates) {
            if (cand.isDirectory && File(cand, "01_seed_and_keys.json").isFile) {
                return cand
            }
        }
        var cur: File? = File(System.getProperty("user.dir", ".")).canonicalFile
        while (cur != null) {
            val check = File(cur, "spec/test-vectors")
            if (check.isDirectory && File(check, "01_seed_and_keys.json").isFile) {
                return check
            }
            cur = cur.parentFile
        }
        throw IllegalStateException("Could not locate spec/test-vectors directory from ${System.getProperty("user.dir")}")
    }

    private fun loadVectorJson(filename: String): JsonObject {
        val file = File(resolveVectorsDir(), filename)
        assertTrue("Expected golden vector file ${file.absolutePath}", file.isFile)
        return ManifestCodec.json.parseToJsonElement(file.readText(StandardCharsets.UTF_8)).jsonObject
    }

    private fun detPatternBytes(n: Int): ByteArray {
        val out = ByteArray(n)
        for (i in 0 until n) {
            out[i] = ((i * 31 + 7) and 0xff).toByte()
        }
        return out
    }

    @Test
    fun testVector01SeedAndKeys(): Unit {
        val vec = loadVectorJson("01_seed_and_keys.json")
        assertEquals("01_seed_and_keys", vec["vector"]!!.jsonPrimitive.content)
        assertEquals(1, vec["proto_v"]!!.jsonPrimitive.int)

        val seed = KeysAndAuth.fromHex(vec["device_master_seed_hex"]!!.jsonPrimitive.content)
        val origin = vec["canonical_relay_origin"]!!.jsonPrimitive.content
        val issuedAt = vec["issued_at"]!!.jsonPrimitive.long
        val exp = vec["expected"]!!.jsonObject

        val dk = KeysAndAuth.deriveDeviceKeys(seed)
        val canon = KeysAndAuth.canonicalRelayOrigin("HTTPS://Relay.Example.COM/")
        assertEquals(origin, canon)

        val relayId = KeysAndAuth.deriveRelayId(canon)
        val mk = dk.deriveMailboxKeys(relayId)

        assertEquals(exp["master_prk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(dk.masterPrk))
        assertEquals(exp["sign_seed_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(dk.signSeed))
        assertEquals(exp["sign_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(dk.signPub))
        assertEquals(exp["sign_pk_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(dk.signPub))
        assertEquals(exp["kem_sk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(dk.kemPrivBytes))
        assertEquals(exp["kem_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(dk.kemPubBytes))
        assertEquals(exp["kem_pk_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(dk.kemPubBytes))
        assertEquals(exp["local_meta_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(dk.localMetaKey))
        assertEquals(exp["device_id"]!!.jsonPrimitive.content, dk.deviceId)
        assertEquals(exp["relay_id"]!!.jsonPrimitive.content, relayId)
        assertEquals(exp["mailbox_auth_seed_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(mk.authSeed))
        assertEquals(exp["mailbox_auth_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(mk.authPub))
        assertEquals(exp["mailbox_auth_pk_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(mk.authPub))
        assertEquals(exp["mailbox_id"]!!.jsonPrimitive.content, mk.mailboxId)

        val cardSigInput = KeysAndAuth.deviceCardSignInput(dk.signPub, dk.kemPubBytes, issuedAt)
        val cardSig = KeysAndAuth.signDeviceCard(dk.signSeed, dk.kemPubBytes, issuedAt)
        assertEquals(exp["card_sig_input_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(cardSigInput))
        assertEquals(exp["card_sig_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(cardSig))
        assertEquals(exp["card_sig_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(cardSig))

        KeysAndAuth.verifyDeviceCard(dk.deviceId, dk.signPub, dk.kemPubBytes, issuedAt, cardSig)

        assertEquals(
            exp["ed25519_pkcs8_der_hex"]!!.jsonPrimitive.content,
            KeysAndAuth.toLowerHex(KeysAndAuth.encodeEd25519Pkcs8(dk.signSeed))
        )
        assertEquals(
            exp["x25519_pkcs8_der_hex"]!!.jsonPrimitive.content,
            KeysAndAuth.toLowerHex(KeysAndAuth.encodeX25519Pkcs8(dk.kemPrivBytes))
        )
        assertEquals(
            exp["ed25519_spki_der_hex"]!!.jsonPrimitive.content,
            KeysAndAuth.toLowerHex(KeysAndAuth.encodeEd25519Spki(dk.signPub))
        )
        assertEquals(
            exp["x25519_spki_der_hex"]!!.jsonPrimitive.content,
            KeysAndAuth.toLowerHex(KeysAndAuth.encodeX25519Spki(dk.kemPubBytes))
        )

        // Negative cases from 01_seed_and_keys.json
        val neg = vec["negative_cases"]!!.jsonObject
        val wrongDevId = neg["wrong_device_id"]!!.jsonPrimitive.content
        val tamperedSig = KeysAndAuth.fromHex(neg["tampered_sig_hex"]!!.jsonPrimitive.content)

        try {
            KeysAndAuth.verifyDeviceCard(wrongDevId, dk.signPub, dk.kemPubBytes, issuedAt, cardSig)
            fail("Expected wrong_device_id to fail")
        } catch (_: CryptoException.DeviceIdMismatch) {
        }

        try {
            KeysAndAuth.verifyDeviceCard(dk.deviceId, dk.signPub, dk.kemPubBytes, issuedAt, tamperedSig)
            fail("Expected tampered_sig_hex to fail")
        } catch (_: CryptoException.InvalidSignature) {
        }

        dk.zero()
        mk.zero()
    }

    @Test
    fun testVector02RelayAuthSig(): Unit {
        val vec = loadVectorJson("02_relay_auth_sig.json")
        val accessKey = vec["access_key"]!!.jsonPrimitive.content
        val hmacKey = KeysAndAuth.deriveRelayHmacKey(accessKey)
        assertEquals(vec["expected_relay_hmac_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(hmacKey))
        assertEquals(
            vec["deposit_token_sample_hash"]!!.jsonPrimitive.content,
            KeysAndAuth.hashDepositToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        )
        assertEquals(
            vec["upload_token_sample_hash"]!!.jsonPrimitive.content,
            KeysAndAuth.hashUploadToken("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
        )

        val cases = vec["cases"]!!.jsonArray
        assertEquals(6, cases.size)
        for (el in cases) {
            val c = el.jsonObject
            val name = c["name"]!!.jsonPrimitive.content
            val method = c["method"]!!.jsonPrimitive.content
            val pathAndQuery = c["path_and_raw_query"]!!.jsonPrimitive.content
            val ts = c["ts"]!!.jsonPrimitive.content
            val nonce = c["nonce"]!!.jsonPrimitive.content
            val isStream = c["is_stream"]!!.jsonPrimitive.boolean
            val rawBody = c["raw_body_utf8"]?.jsonPrimitive?.content.orEmpty()
            val streamLen = c["stream_content_length"]?.jsonPrimitive?.longOrNull ?: 0L
            val depositToken = c["deposit_token"]?.jsonPrimitive?.content.orEmpty()
            val uploadToken = c["upload_token"]?.jsonPrimitive?.content.orEmpty()

            val bodyBind = if (isStream) {
                KeysAndAuth.bodyBindingStream(streamLen)
            } else {
                KeysAndAuth.bodyBindingControl(rawBody.toByteArray(StandardCharsets.UTF_8))
            }
            val extraBind = KeysAndAuth.extraTokenBinding(depositToken, uploadToken)
            val canonReq = KeysAndAuth.buildCanonicalRequest(method, pathAndQuery, ts, nonce, bodyBind, extraBind)
            val sigHex = KeysAndAuth.signRelayRequest(accessKey, method, pathAndQuery, ts, nonce, bodyBind, extraBind)

            assertEquals("$name body_binding", c["expected_body_binding"]!!.jsonPrimitive.content, bodyBind)
            assertEquals("$name extra_token_binding", c["expected_extra_token_binding"]!!.jsonPrimitive.content, extraBind)
            assertEquals("$name canonical_req", c["expected_canonical_req"]!!.jsonPrimitive.content, canonReq)
            assertEquals("$name sig_hex", c["expected_sig_hex"]!!.jsonPrimitive.content, sigHex)
            assertTrue(KeysAndAuth.verifyRelayRequest(accessKey, method, pathAndQuery, ts, nonce, bodyBind, extraBind, sigHex))
            assertFalse(KeysAndAuth.verifyRelayRequest(accessKey, method, pathAndQuery, ts, nonce, bodyBind, extraBind, sigHex.uppercase()))
        }

        val mbCase = vec["mailbox_sig_case"]!!.jsonObject
        val mbSeed = KeysAndAuth.fromHex(mbCase["mailbox_auth_seed_hex"]!!.jsonPrimitive.content)
        val mbPk = KeysAndAuth.ed25519PublicKeyFromSeed(mbSeed)
        assertEquals(mbCase["mailbox_auth_pk_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(mbPk))
        val mbId = mbCase["mailbox_id"]!!.jsonPrimitive.content
        assertEquals(mbId, KeysAndAuth.deriveMailboxId(mbPk))

        val mbMethod = mbCase["method"]!!.jsonPrimitive.content
        val mbPath = mbCase["path_and_raw_query"]!!.jsonPrimitive.content
        val mbTs = mbCase["ts"]!!.jsonPrimitive.content
        val mbNonce = mbCase["nonce"]!!.jsonPrimitive.content
        val mbBody = mbCase["raw_body_utf8"]!!.jsonPrimitive.content.toByteArray(StandardCharsets.UTF_8)
        val mbBodyBind = KeysAndAuth.bodyBindingControl(mbBody)
        val mbSigInput = KeysAndAuth.buildMailboxSigInput(mbMethod, mbPath, mbId, mbTs, mbNonce, mbBodyBind)
        val mbSig = KeysAndAuth.signMailboxRequest(mbSeed, mbMethod, mbPath, mbId, mbTs, mbNonce, mbBodyBind)

        assertEquals(mbCase["expected_body_binding"]!!.jsonPrimitive.content, mbBodyBind)
        assertEquals(mbCase["expected_sig_input"]!!.jsonPrimitive.content, mbSigInput)
        assertEquals(mbCase["expected_mailbox_sig_b64u"]!!.jsonPrimitive.content, mbSig)
        assertTrue(KeysAndAuth.verifyMailboxRequest(mbPk, mbMethod, mbPath, mbId, mbTs, mbNonce, mbBodyBind, mbSig))

        val skewObj = vec["clock_skew_cases"]!!.jsonObject
        val serverTs = skewObj["server_ts"]!!.jsonPrimitive.long
        val maxSkew = skewObj["max_skew_sec"]!!.jsonPrimitive.long
        for (sc in skewObj["cases"]!!.jsonArray) {
            val ts = sc.jsonObject["ts"]!!.jsonPrimitive.long
            val expect409 = sc.jsonObject["expect_clock_skew_409"]!!.jsonPrimitive.boolean
            val skewed = kotlin.math.abs(ts - serverTs) > maxSkew
            assertEquals(expect409, skewed)
        }
    }

    @Test
    fun testVector03HandshakeQrOob(): Unit {
        val vec = loadVectorJson("03_handshake_qr_oob.json")
        val roomId = vec["room_id"]!!.jsonPrimitive.content
        val purpose = vec["purpose"]!!.jsonPrimitive.content
        val eASk = KeysAndAuth.fromHex(vec["e_a_sk_hex"]!!.jsonPrimitive.content)
        val eBSk = KeysAndAuth.fromHex(vec["e_b_sk_hex"]!!.jsonPrimitive.content)
        val nA = KeysAndAuth.fromHex(vec["n_a_hex"]!!.jsonPrimitive.content)
        val nB = KeysAndAuth.fromHex(vec["n_b_hex"]!!.jsonPrimitive.content)
        val oob = KeysAndAuth.fromHex(vec["oob_secret_hex"]!!.jsonPrimitive.content)

        val pubA = KeysAndAuth.x25519PublicKeyFromPrivate(eASk)
        val pubB = KeysAndAuth.x25519PublicKeyFromPrivate(eBSk)
        assertEquals(vec["e_a_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(pubA))
        assertEquals(vec["e_b_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(pubB))

        val shared = KeysAndAuth.x25519SharedSecret(eASk, pubB)
        val t1 = Handshake.buildQrTranscript(purpose, roomId, pubA, nA, pubB, nB)
        assertEquals(154, t1.size)

        val resA = Handshake.deriveQrOobSession(purpose, roomId, eASk, pubB, pubA, nA, pubB, nB, oob)
        val resB = Handshake.deriveQrOobSession(purpose, roomId, eBSk, pubA, pubA, nA, pubB, nB, oob)
        assertArrayEquals(resA.sessionKey, resB.sessionKey)
        assertArrayEquals(resA.macA, resB.macA)
        assertArrayEquals(resA.macB, resB.macB)

        val exp = vec["expected"]!!.jsonObject
        assertEquals(exp["shared_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(shared))
        assertEquals(exp["transcript_1_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(t1))
        assertEquals(exp["th_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.th))
        assertEquals(exp["prk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.prk))
        assertEquals(exp["session_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.sessionKey))
        assertEquals(exp["confirm_key_a_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.confirmKeyA))
        assertEquals(exp["confirm_key_b_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.confirmKeyB))
        assertEquals(exp["mac_a_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(resA.macA))
        assertEquals(exp["mac_b_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(resA.macB))

        // oneshot_part0
        val p0Obj = vec["oneshot_part0"]!!.jsonObject
        val msgId = KeysAndAuth.fromHex(p0Obj["msg_id_hex"]!!.jsonPrimitive.content)
        val (p0Key, p0Np) = Handshake.deriveOneshotPart0Keys(resA.sessionKey, msgId)
        assertEquals(p0Obj["expected_part0_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(p0Key))
        assertEquals(p0Obj["expected_part0_nonce_prefix_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(p0Np))

        // pipe_ctrl
        val ctrlObj = vec["pipe_ctrl"]!!.jsonObject
        val (ctrlKey, ctrlNp) = Handshake.derivePipeCtrlKeys(resA.th, resA.sessionKey)
        assertEquals(ctrlObj["expected_ctrl_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(ctrlKey))
        assertEquals(ctrlObj["expected_ctrl_np_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(ctrlNp))

        for (frameEl in ctrlObj["frames"]!!.jsonArray) {
            val f = frameEl.jsonObject
            val seq = f["ctrl_seq"]!!.jsonPrimitive.long
            val ptUtf8 = f["plaintext_utf8"]!!.jsonPrimitive.content
            val aad = Handshake.buildPipeCtrlAad(resA.th, seq)
            assertEquals(57, aad.size)
            assertEquals(f["expected_aad_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(aad))

            val ct = Handshake.sealPipeCtrl(ctrlKey, ctrlNp, resA.th, seq, ptUtf8.toByteArray(StandardCharsets.UTF_8))
            assertEquals(f["expected_ct_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(ct))

            val opened = Handshake.openPipeCtrlVerified(
                ctrlKey32 = ctrlKey,
                ctrlNp7 = ctrlNp,
                th32 = resB.th,
                ctrlSeq = seq,
                fromInitiator = (seq % 2L == 0L),
                lastSeenSeq = -1L,
                ciphertext = ct,
            )
            assertEquals(ptUtf8, String(opened, StandardCharsets.UTF_8))
        }

        // pair_bind
        val pbObj = vec["pair_bind"]!!.jsonObject
        val resPair = Handshake.deriveQrOobSession(
            pbObj["purpose"]!!.jsonPrimitive.content,
            roomId,
            eASk,
            pubB,
            pubA,
            nA,
            pubB,
            nB,
            oob,
        )
        val (pairNa, pairNb) = Handshake.derivePairBindNonces(resPair.prk)
        assertEquals(pbObj["expected_th_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resPair.th))
        assertEquals(pbObj["expected_prk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resPair.prk))
        assertEquals(pbObj["expected_session_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resPair.sessionKey))
        assertEquals(pbObj["expected_pair_nonce_a_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(pairNa))
        assertEquals(pbObj["expected_pair_nonce_b_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(pairNb))

        val ptA = pbObj["plaintext_a_utf8"]!!.jsonPrimitive.content
        val ptB = pbObj["plaintext_b_utf8"]!!.jsonPrimitive.content
        val ctA = Handshake.sealPairBind(resPair.sessionKey, resPair.prk, resPair.th, isInitiator = true, ptA.toByteArray(StandardCharsets.UTF_8))
        val ctB = Handshake.sealPairBind(resPair.sessionKey, resPair.prk, resPair.th, isInitiator = false, ptB.toByteArray(StandardCharsets.UTF_8))
        assertEquals(pbObj["expected_ct_a_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(ctA))
        assertEquals(pbObj["expected_ct_b_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(ctB))
        assertEquals(ptA, String(Handshake.openPairBind(resPair.sessionKey, resPair.prk, resPair.th, fromInitiator = true, ctA), StandardCharsets.UTF_8))
        assertEquals(ptB, String(Handshake.openPairBind(resPair.sessionKey, resPair.prk, resPair.th, fromInitiator = false, ctB), StandardCharsets.UTF_8))

        // Negative cases
        val neg = vec["negative_cases"]!!.jsonObject
        val wrongOob = KeysAndAuth.fromHex(neg["wrong_oob_secret_hex"]!!.jsonPrimitive.content)
        val resWrong = Handshake.deriveQrOobSession(purpose, roomId, eBSk, pubA, pubA, nA, pubB, nB, wrongOob)
        try {
            Handshake.verifyMac(resA.macB, resWrong.macB)
            fail("Expected MAC mismatch for wrong oob_secret")
        } catch (_: CryptoException.MacMismatch) {
        }

        val lowOrderPk = KeysAndAuth.fromHex(neg["low_order_all_zero_pk_hex"]!!.jsonPrimitive.content)
        try {
            KeysAndAuth.x25519SharedSecret(eASk, lowOrderPk)
            fail("Expected all-zero shared secret rejection")
        } catch (_: CryptoException.AllZeroSharedKey) {
        }
    }

    @Test
    fun testVector04HandshakeCommitSas(): Unit {
        val vec = loadVectorJson("04_handshake_commit_sas.json")
        val roomId = vec["room_id"]!!.jsonPrimitive.content
        val purpose = vec["purpose"]!!.jsonPrimitive.content
        val eASk = KeysAndAuth.fromHex(vec["e_a_sk_hex"]!!.jsonPrimitive.content)
        val eBSk = KeysAndAuth.fromHex(vec["e_b_sk_hex"]!!.jsonPrimitive.content)
        val nA = KeysAndAuth.fromHex(vec["n_a_hex"]!!.jsonPrimitive.content)
        val nB = KeysAndAuth.fromHex(vec["n_b_hex"]!!.jsonPrimitive.content)

        val pubA = KeysAndAuth.x25519PublicKeyFromPrivate(eASk)
        val pubB = KeysAndAuth.x25519PublicKeyFromPrivate(eBSk)
        assertEquals(vec["e_a_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(pubA))
        assertEquals(vec["e_b_pk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(pubB))

        val commitA = Handshake.computeCommitA(purpose, roomId, pubA, nA)
        val t2 = Handshake.buildSasTranscript(purpose, roomId, commitA, pubA, nA, pubB, nB)
        assertEquals(187, t2.size)

        val resA = Handshake.deriveSasSession(purpose, roomId, eASk, pubB, commitA, pubA, nA, pubB, nB)
        val resB = Handshake.deriveSasSession(purpose, roomId, eBSk, pubA, commitA, pubA, nA, pubB, nB)
        assertArrayEquals(resA.sessionKey, resB.sessionKey)
        assertEquals(resA.sasStr, resB.sasStr)

        val exp = vec["expected"]!!.jsonObject
        assertEquals(exp["commit_a_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(commitA))
        assertEquals(exp["commit_a_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(commitA))
        assertEquals(exp["transcript_2_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(t2))
        assertEquals(exp["th_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.th))
        assertEquals(exp["prk_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.prk))
        assertEquals(exp["session_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.sessionKey))
        assertEquals(exp["sas_bytes_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.sasBytes))
        assertEquals(exp["sas_int"]!!.jsonPrimitive.int, resA.sasInt)
        assertEquals(exp["sas_str"]!!.jsonPrimitive.content, resA.sasStr)
        assertEquals("001807", resA.sasStr)
        assertEquals(exp["confirm_key_a_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.confirmKeyA))
        assertEquals(exp["confirm_key_b_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(resA.confirmKeyB))
        assertEquals(exp["mac_a_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(resA.macA))
        assertEquals(exp["mac_b_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(resA.macB))

        val (ctrlKey, ctrlNp) = Handshake.derivePipeCtrlKeys(resA.th, resA.sessionKey)
        assertEquals(exp["pipe_ctrl_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(ctrlKey))
        assertEquals(exp["pipe_ctrl_np_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(ctrlNp))

        val ctrlPt = exp["pipe_ctrl_seq0_pt_utf8"]!!.jsonPrimitive.content
        val ctrlCt = Handshake.sealPipeCtrl(ctrlKey, ctrlNp, resA.th, 0L, ctrlPt.toByteArray(StandardCharsets.UTF_8))
        assertEquals(exp["pipe_ctrl_seq0_ct_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(ctrlCt))

        // Negative case: tampered E_a fails commit_a verification
        val tamperedEa = KeysAndAuth.fromHex(vec["negative_cases"]!!.jsonObject["tampered_e_a_pk_hex"]!!.jsonPrimitive.content)
        try {
            Handshake.verifyCommitA(purpose, roomId, tamperedEa, nA, commitA)
            fail("Expected tampered E_a to fail commit_a verification")
        } catch (_: CryptoException.CommitMismatch) {
        }
    }
}
