package com.yellowdking.synctool.crypto

import com.yellowdking.synctool.envelope.ManifestCodec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class GoldenVectorsStreamTest {

    private fun loadVectorJson(filename: String): JsonObject {
        val candidates = listOf(
            File("../../spec/test-vectors"),
            File("../spec/test-vectors"),
            File("spec/test-vectors"),
        )
        val dir = candidates.firstOrNull { it.isDirectory && File(it, filename).isFile }
            ?: run {
                var cur: File? = File(System.getProperty("user.dir", ".")).canonicalFile
                var found: File? = null
                while (cur != null) {
                    val check = File(cur, "spec/test-vectors")
                    if (check.isDirectory && File(check, filename).isFile) {
                        found = check
                        break
                    }
                    cur = cur.parentFile
                }
                found
            }
            ?: throw IllegalStateException("Could not locate spec/test-vectors/$filename")
        return ManifestCodec.json.parseToJsonElement(File(dir, filename).readText(StandardCharsets.UTF_8)).jsonObject
    }

    private fun detPatternBytes(n: Int): ByteArray {
        val out = ByteArray(n)
        for (i in 0 until n) {
            out[i] = ((i * 31 + 7) and 0xff).toByte()
        }
        return out
    }

    @Test
    fun testVector05Paired0RttEnvelope(): Unit {
        val vec = loadVectorJson("05_paired_0rtt_envelope.json")
        val senderSeed = KeysAndAuth.fromHex(vec["sender_master_seed_hex"]!!.jsonPrimitive.content)
        val recipSeed = KeysAndAuth.fromHex(vec["recipient_master_seed_hex"]!!.jsonPrimitive.content)
        val ephSk = KeysAndAuth.fromHex(vec["ephemeral_sk_hex"]!!.jsonPrimitive.content)
        val msgId = KeysAndAuth.fromHex(vec["msg_id_hex"]!!.jsonPrimitive.content)
        val createdAt = vec["created_at"]!!.jsonPrimitive.long
        val manifestUtf8 = vec["manifest_utf8"]!!.jsonPrimitive.content.toByteArray(StandardCharsets.UTF_8)
        val manifestSha = KeysAndAuth.sha256(manifestUtf8)
        assertEquals(vec["manifest_sha256_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(manifestSha))

        val senderDk = KeysAndAuth.deriveDeviceKeys(senderSeed)
        val recipDk = KeysAndAuth.deriveDeviceKeys(recipSeed)

        val sealed = SealedHeader.seal0RttHeaderDeterministic(
            senderKeys = senderDk,
            ephemeralSk32 = ephSk,
            msgIdRaw16 = msgId,
            recipientIdRaw16 = recipDk.deviceIdRaw,
            recipientKemPub32 = recipDk.kemPubBytes,
            createdAt = createdAt,
            manifestSha256 = manifestSha,
        )
        assertEquals(208, sealed.sealedHeader.size)
        val sealedB64 = KeysAndAuth.b64uEncode(sealed.sealedHeader)
        assertEquals(278, sealedB64.length)

        val exp = vec["expected"]!!.jsonObject
        assertEquals(exp["sender_device_id"]!!.jsonPrimitive.content, senderDk.deviceId)
        assertEquals(exp["sender_sign_pk_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(senderDk.signPub))
        assertEquals(exp["recipient_device_id"]!!.jsonPrimitive.content, recipDk.deviceId)
        assertEquals(exp["recipient_kem_pk_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(recipDk.kemPubBytes))

        val clearHdr = sealed.sealedHeader.copyOfRange(0, SealedHeader.CLEAR_HEADER_SIZE)
        val sigInput = SealedHeader.buildZeroRttSigInput(clearHdr, senderDk.deviceIdRaw, recipDk.deviceIdRaw, createdAt, manifestSha)
        assertEquals(149, sigInput.size)
        assertEquals(exp["clear_header_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(clearHdr))
        assertEquals(exp["sig_input_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(sigInput))
        assertEquals(exp["sealed_header_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(sealed.sealedHeader))
        assertEquals(exp["sealed_header_b64u"]!!.jsonPrimitive.content, sealedB64)
        assertEquals(exp["part0_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(sealed.part0Key))
        assertEquals(exp["part0_nonce_prefix_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(sealed.part0NoncePrefix))

        val opened = SealedHeader.open0RttHeader(recipDk, sealed.sealedHeader) { sid ->
            if (sid == senderDk.deviceId) senderDk.signPub else null
        }
        assertEquals(exp["sender_sig_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(opened.senderSig))
        assertArrayEquals(sealed.part0Key, opened.part0Key)
        assertArrayEquals(sealed.part0NoncePrefix, opened.part0NoncePrefix)

        val directAck = SealedHeader.computeDirectAckMac(sealed.part0Key, msgId)
        assertEquals(exp["direct_ack_mac_b64u"]!!.jsonPrimitive.content, KeysAndAuth.b64uEncode(directAck))
        SealedHeader.verifyDirectAckMac(sealed.part0Key, msgId, directAck)

        val neg = vec["negative_cases"]!!.jsonObject
        val tamperedHdr = KeysAndAuth.b64uDecode(neg["tampered_clear_header_b64u"]!!.jsonPrimitive.content)
        try {
            SealedHeader.open0RttHeader(recipDk, tamperedHdr) { senderDk.signPub }
            fail("Expected tampered clear_header to fail")
        } catch (_: CryptoException) {
        }

        val wrongRecipDk = KeysAndAuth.deriveDeviceKeys(KeysAndAuth.fromHex(neg["wrong_recipient_master_seed_hex"]!!.jsonPrimitive.content))
        try {
            SealedHeader.open0RttHeader(wrongRecipDk, sealed.sealedHeader) { senderDk.signPub }
            fail("Expected wrong recipient key to fail")
        } catch (_: CryptoException) {
        }

        val badAck = KeysAndAuth.b64uDecode(neg["tampered_direct_ack_mac_b64u"]!!.jsonPrimitive.content)
        try {
            SealedHeader.verifyDirectAckMac(sealed.part0Key, msgId, badAck)
            fail("Expected tampered direct_ack_mac to fail")
        } catch (_: CryptoException.MacMismatch) {
        }
    }

    @Test
    fun testVector06StreamAeadAndPadding(): Unit {
        val vec = loadVectorJson("06_stream_aead_and_padding.json")
        val padObj = vec["manifest_padding"]!!.jsonObject
        for (cEl in padObj["cases"]!!.jsonArray) {
            val c = cEl.jsonObject
            val rawLen = c["raw_len"]!!.jsonPrimitive.int
            val raw = detPatternBytes(rawLen)
            val padded = StreamCipher.padManifest(raw)
            assertEquals(c["expected_padded_len"]!!.jsonPrimitive.int, padded.size)
            assertEquals(c["expected_padded_sha256"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(KeysAndAuth.sha256(padded)))
            assertEquals(c["expected_prefix_16_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(padded.copyOfRange(0, 16)))
            assertArrayEquals(raw, StreamCipher.unpadManifest(padded))
        }

        try {
            StreamCipher.unpadManifest(ByteArray(4096))
            fail("Expected L=0 padded manifest rejection")
        } catch (_: CryptoException.InvalidPadding) {
        }
        val dirtyTail = StreamCipher.padManifest(detPatternBytes(1))
        dirtyTail[dirtyTail.lastIndex] = 0x01
        try {
            StreamCipher.unpadManifest(dirtyTail)
            fail("Expected non-zero tail padding rejection")
        } catch (_: CryptoException.InvalidPadding) {
        }
        try {
            StreamCipher.unpadManifest(ByteArray(4095))
            fail("Expected misaligned padded length rejection")
        } catch (_: CryptoException.InvalidPadding) {
        }
        val valid1Bucket = StreamCipher.padManifest(detPatternBytes(10))
        val overPadded2Buckets = ByteArray(8192).also { System.arraycopy(valid1Bucket, 0, it, 0, valid1Bucket.size) }
        try {
            StreamCipher.unpadManifest(overPadded2Buckets)
            fail("Expected excess 4 KiB bucket rejection")
        } catch (_: CryptoException.InvalidPadding) {
        }

        val streamObj = vec["stream_aead"]!!.jsonObject
        val msgId = KeysAndAuth.fromHex(streamObj["msg_id_hex"]!!.jsonPrimitive.content)
        val partId = streamObj["part_id"]!!.jsonPrimitive.int
        val blobKey = KeysAndAuth.fromHex(streamObj["blob_key_hex"]!!.jsonPrimitive.content)
        val (encKey, noncePfx) = StreamCipher.deriveBlobPartKeys(msgId, partId, blobKey)
        assertEquals(streamObj["expected_enc_key_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(encKey))
        assertEquals(streamObj["expected_nonce_prefix_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(noncePfx))

        for (cEl in streamObj["cases"]!!.jsonArray) {
            val c = cEl.jsonObject
            val name = c["name"]!!.jsonPrimitive.content
            val ptLen = c["plaintext_len"]!!.jsonPrimitive.int
            val pt = detPatternBytes(ptLen)
            assertEquals("$name pt sha", c["plaintext_sha256"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(KeysAndAuth.sha256(pt)))

            val totalBlocks = StreamCipher.totalBlocks(ptLen.toLong())
            assertEquals("$name total_blocks", c["expected_total_blocks"]!!.jsonPrimitive.long, totalBlocks.toLong())

            val firstPtLen = if (totalBlocks == 1u) ptLen else StreamCipher.CHUNK_PLAINTEXT_MAX
            val firstNonce = StreamCipher.buildChunkNonce(noncePfx, 0u, totalBlocks == 1u)
            val firstAad = StreamCipher.buildChunkAad(msgId, partId, 0u, totalBlocks == 1u, firstPtLen)
            assertEquals(46, firstAad.size)
            assertEquals("$name first nonce", c["first_block_nonce_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(firstNonce))
            assertEquals("$name first aad", c["first_block_aad_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(firstAad))

            val lastBlkIdx = totalBlocks - 1u
            val lastPtLen = if (ptLen == 0) 0 else (((ptLen - 1) % StreamCipher.CHUNK_PLAINTEXT_MAX) + 1)
            val lastNonce = StreamCipher.buildChunkNonce(noncePfx, lastBlkIdx, true)
            val lastAad = StreamCipher.buildChunkAad(msgId, partId, lastBlkIdx, true, lastPtLen)
            assertEquals("$name last nonce", c["last_block_nonce_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(lastNonce))
            assertEquals("$name last aad", c["last_block_aad_hex"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(lastAad))

            val ctOut = ByteArrayOutputStream()
            val (ptN, ctN) = StreamCipher.encryptPartStream(ByteArrayInputStream(pt), ctOut, encKey, noncePfx, msgId, partId)
            val ctBytes = ctOut.toByteArray()
            assertEquals(ptLen.toLong(), ptN)
            assertEquals(c["expected_ciphertext_len"]!!.jsonPrimitive.long, ctN)
            assertEquals(c["expected_ciphertext_sha256"]!!.jsonPrimitive.content, KeysAndAuth.toLowerHex(KeysAndAuth.sha256(ctBytes)))
            assertEquals(c["expected_nano_chunk_count"]!!.jsonPrimitive.int, StreamCipher.transportChunkCount(ctN, 4))
            assertEquals(c["expected_std_chunk_count"]!!.jsonPrimitive.int, StreamCipher.transportChunkCount(ctN, 16))

            c["ciphertext_hex"]?.jsonPrimitive?.content?.let { wantHex ->
                assertEquals(wantHex, KeysAndAuth.toLowerHex(ctBytes))
            }
            c["ciphertext_first_32_hex"]?.jsonPrimitive?.content?.let { wantFirst ->
                assertEquals(wantFirst, KeysAndAuth.toLowerHex(ctBytes.copyOfRange(0, 32)))
            }
            c["ciphertext_last_32_hex"]?.jsonPrimitive?.content?.let { wantLast ->
                assertEquals(wantLast, KeysAndAuth.toLowerHex(ctBytes.copyOfRange(ctBytes.size - 32, ctBytes.size)))
            }

            val decOut = ByteArrayOutputStream()
            val decN = StreamCipher.decryptPartStream(ByteArrayInputStream(ctBytes), decOut, encKey, noncePfx, msgId, partId)
            assertEquals(ptLen.toLong(), decN)
            assertArrayEquals(pt, decOut.toByteArray())

            if (name == "two_blocks_65537B") {
                try {
                    StreamCipher.decryptPartStream(
                        ByteArrayInputStream(ctBytes.copyOfRange(0, StreamCipher.CHUNK_CIPHERTEXT_MAX)),
                        ByteArrayOutputStream(),
                        encKey,
                        noncePfx,
                        msgId,
                        partId,
                    )
                    fail("Expected truncated stream rejection")
                } catch (_: CryptoException) {
                }
                val tampered = ctBytes.copyOf()
                tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
                try {
                    StreamCipher.decryptPartStream(ByteArrayInputStream(tampered), ByteArrayOutputStream(), encKey, noncePfx, msgId, partId)
                    fail("Expected tampered tag rejection")
                } catch (_: CryptoException) {
                }
                try {
                    StreamCipher.decryptPartStream(ByteArrayInputStream(ctBytes), ByteArrayOutputStream(), encKey, noncePfx, msgId, 2)
                    fail("Expected cross-part_id splice rejection")
                } catch (_: CryptoException) {
                }
            }
            if (name == "multi_chunk_300000B") {
                val reordered = ctBytes.copyOf()
                System.arraycopy(ctBytes, StreamCipher.CHUNK_CIPHERTEXT_MAX, reordered, 0, StreamCipher.CHUNK_CIPHERTEXT_MAX)
                System.arraycopy(ctBytes, 0, reordered, StreamCipher.CHUNK_CIPHERTEXT_MAX, StreamCipher.CHUNK_CIPHERTEXT_MAX)
                try {
                    StreamCipher.decryptPartStream(ByteArrayInputStream(reordered), ByteArrayOutputStream(), encKey, noncePfx, msgId, partId)
                    fail("Expected reordered STREAM blocks rejection")
                } catch (_: CryptoException) {
                }
            }
        }
    }
}
