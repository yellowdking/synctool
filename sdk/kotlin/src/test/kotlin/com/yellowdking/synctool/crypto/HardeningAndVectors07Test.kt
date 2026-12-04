package com.yellowdking.synctool.crypto

import com.yellowdking.synctool.client.RollingBlockDecryptor
import com.yellowdking.synctool.client.decryptChunkBufferInto
import com.yellowdking.synctool.envelope.BlobDescriptor
import com.yellowdking.synctool.envelope.CachedManifestEntry
import com.yellowdking.synctool.envelope.DEFAULT_SEEN_MSG_MAX_ENTRIES
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.Manifest
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.MemoryKeyStore
import com.yellowdking.synctool.envelope.PairOffer
import com.yellowdking.synctool.envelope.ReceivedBlob
import com.yellowdking.synctool.envelope.Redact
import com.yellowdking.synctool.envelope.SenderInfo
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.SyncUri
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class HardeningAndVectors07Test {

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

    @Test
    fun testVector07CrockfordRoomIdAndLuhnMod32(): Unit {
        val vec = loadVectorJson("07_crockford_room_id.json")
        assertEquals(Crockford.CROCKFORD_ALPHABET, vec["alphabet"]!!.jsonPrimitive.content)

        for (cEl in vec["encode_decode_cases"]!!.jsonArray) {
            val c = cEl.jsonObject
            val raw = KeysAndAuth.fromHex(c["raw_hex"]!!.jsonPrimitive.content)
            val canon = Crockford.encodeRoomId(raw)
            val disp = Crockford.formatRoomId(canon)
            assertEquals(c["canonical"]!!.jsonPrimitive.content, canon)
            assertEquals(c["display"]!!.jsonPrimitive.content, disp)
            assertArrayEquals(raw, Crockford.decodeRoomId(disp))

            val withCheck = Crockford.appendLuhnMod32(canon)
            assertEquals(9, withCheck.length)
            assertTrue(Crockford.verifyLuhnMod32(withCheck))
            val flipped = (if (withCheck[0] == '0') "1" else "0") + withCheck.substring(1)
            assertFalse(Crockford.verifyLuhnMod32(flipped))
        }

        for (nEl in vec["normalize_cases"]!!.jsonArray) {
            val n = nEl.jsonObject
            assertEquals(n["expected"]!!.jsonPrimitive.content, Crockford.normalizeRoomId(n["input"]!!.jsonPrimitive.content))
        }

        for (invEl in vec["invalid_cases"]!!.jsonArray) {
            val inv = invEl.jsonPrimitive.content
            try {
                Crockford.normalizeRoomId(inv)
                fail("Expected invalid room_id '$inv' to fail")
            } catch (_: CryptoException.InvalidRoomId) {
            }
        }

        for (bad in listOf("K7M9P2\ufb01", "K7M9P2X\u017f", "K7M9P2X\u212a")) {
            try {
                Crockford.normalizeRoomId(bad)
                fail("Expected non-ASCII room_id '$bad' to fail")
            } catch (_: CryptoException.InvalidRoomId) {
            }
        }
    }

    @Test
    fun testCryptoHardeningMultiPinAndLocalMetaCache(): Unit = runBlocking {
        val (sk, _) = KeysAndAuth.generateEphemeralX25519()
        val lowOrderHexes = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
        )
        for (h in lowOrderHexes) {
            try {
                KeysAndAuth.x25519SharedSecret(sk, KeysAndAuth.fromHex(h))
                fail("Expected low-order X25519 point $h to fail")
            } catch (_: CryptoException.AllZeroSharedKey) {
            }
        }

        val dk = KeysAndAuth.deriveDeviceKeys(ByteArray(32) { 0x11 })
        val sig = KeysAndAuth.signDeviceCard(dk.signSeed, dk.kemPubBytes, 1700000000L)
        val orderL = BigInteger("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)
        val sBe = ByteArray(32) { i -> sig[63 - i] }
        val sPlusLBe = BigInteger(1, sBe).add(orderL).toByteArray().let { raw ->
            if (raw.size == 33 && raw[0].toInt() == 0) raw.copyOfRange(1, 33) else raw
        }
        val malleableSig = sig.copyOf()
        for (i in 0 until 32) malleableSig[32 + i] = 0
        for (i in sPlusLBe.indices) {
            malleableSig[32 + i] = sPlusLBe[sPlusLBe.size - 1 - i]
        }
        try {
            KeysAndAuth.verifyDeviceCard(dk.deviceId, dk.signPub, dk.kemPubBytes, 1700000000L, malleableSig)
            fail("Expected S+L non-canonical Ed25519 signature to fail")
        } catch (_: CryptoException.InvalidSignature) {
        }

        val smallOrderEdPk = KeysAndAuth.fromHex("0100000000000000000000000000000000000000000000000000000000000000")
        assertFalse(KeysAndAuth.ed25519VerifyStrict(smallOrderEdPk, ByteArray(10), ByteArray(64)))

        assertEquals("http://[::1]:8080", KeysAndAuth.canonicalRelayOrigin("http://[0:0:0:0:0:0:0:1]:8080/"))
        assertEquals("http://[::ffff:127.0.0.1]:8080", KeysAndAuth.canonicalRelayOrigin("http://[::ffff:127.0.0.1]:8080"))
        assertEquals("https://[2001:db8::1]:8443", KeysAndAuth.canonicalRelayOrigin("https://[2001:0db8:0:0:0:0:0:1]:8443"))
        try {
            KeysAndAuth.canonicalRelayOrigin("https://admin:SUPER_SECRET@relay.example.com:443#k=TOP_SECRET")
            fail("Expected userinfo/fragment URL rejection")
        } catch (e: CryptoException.InvalidRelayUrl) {
            assertFalse(e.message.orEmpty().contains("SECRET"))
        }

        val pin1 = "a".repeat(64)
        val pin2 = "b".repeat(64)
        val relayUri = "synctool://relay?v=1&u=https%3A%2F%2F43.155.231.14%3A54843&pin=${pin1.uppercase()},$pin2#k=${"K".repeat(43)}"
        val parsedRelay = SyncUri.parseRelayUri(relayUri)
        assertEquals(listOf(pin1, pin2), parsedRelay.spkiPins)
        assertEquals(pin1, parsedRelay.spkiPin)
        assertFalse(parsedRelay.toString().contains("KKKKKKKK"))
        assertFalse(Redact.redactMessage("failed on $relayUri").contains("KKKKKKKK"))

        val pairOffer = PairOffer(
            roomId = "K7M9P2XQ",
            mode = 1,
            purpose = "pair",
            endpoint = "https://43.155.231.14:54843",
            spkiPins = listOf(pin1, pin2),
            oobSecret = ByteArray(16) { 0x55 },
            accessKey = "A".repeat(43),
        )
        val formattedPair = SyncUri.formatPairUri(pairOffer)
        val reparsedPair = SyncUri.parsePairUri(formattedPair)
        assertEquals(listOf(pin1, pin2), reparsedPair.spkiPins)
        assertEquals(pin1, reparsedPair.spkiPin)

        val sc = StreamCipher(ByteArray(32) { 1 }, ByteArray(7) { 2 }, ByteArray(16) { 3 }, 1)
        val finalBlk0 = sc.sealBlockAt(0u, isFinal = true, plaintext = byteArrayOf(0x42))
        val forgedBlk1 = sc.sealBlockAt(1u, isFinal = false, plaintext = ByteArray(StreamCipher.CHUNK_PLAINTEXT_MAX))
        val maliciousConcat = finalBlk0 + forgedBlk1
        try {
            decryptChunkBufferInto(
                sc = sc,
                chunkBytes = maliciousConcat,
                startBlockIdx = 0u,
                totalBlocks = 1u,
                isLastTransportChunk = true,
                alreadySawFinal = false,
                sink = ByteArrayOutputStream(),
            )
            fail("Expected ST-P0-2 post-final block injection to fail")
        } catch (se: SyncError) {
            assertTrue(se.code == ErrorCode.ERR_STREAM_TRUNCATED || se.code == ErrorCode.ERR_CRYPTO_DECRYPT_FAILED)
        }

        val ks = MemoryKeyStore()
        val m = Manifest(
            msgId = "9f86d081884c7d659a2feaa0c55ad015",
            appId = "com.yellowdking.gravityssh",
            schema = "gravityssh.vault.v1",
            createdAt = 1764246000L,
            sender = SenderInfo(deviceId = dk.deviceId, label = "Desktop"),
            blobs = emptyList(),
        )
        ks.putCachedManifest(
            CachedManifestEntry(
                itemId = "itm_test",
                cachedAt = 1764246000L,
                expiresAt = 1764332400L,
                manifestSha256 = "33".repeat(32),
                manifest = m,
            )
        )
        val loaded = ks.getCachedManifest("itm_test")
        assertNotNull(loaded)
        assertEquals(m.msgId, loaded!!.manifest.msgId)
        ks.pruneCachedManifests(emptySet())
        assertNull(ks.getCachedManifest("itm_test"))
        dk.zero()
        Unit
    }

    @Test
    fun testSeenMsgIdsHardCapAndWatermarkAdvancement(): Unit = runBlocking {
        val ks = MemoryKeyStore()
        val nowSec = System.currentTimeMillis() / 1000L
        // Insert DEFAULT_SEEN_MSG_MAX_ENTRIES + 5 recent entries (all within 30d window)
        val total = DEFAULT_SEEN_MSG_MAX_ENTRIES + 5
        for (i in 0 until total) {
            val id = String.format("%032x", i)
            ks.markSeenMsgId(id, createdAt = nowSec - 100 + i, seenAt = nowSec - 100 + i)
        }
        // Oldest 5 entries (0..4) must be evicted and replayWatermarkTs advanced
        for (i in 0 until 5) {
            assertFalse("Expected oldest entry $i to be evicted", ks.hasSeenMsgId(String.format("%032x", i)))
        }
        assertTrue(ks.hasSeenMsgId(String.format("%032x", 5)))
        assertTrue(ks.hasSeenMsgId(String.format("%032x", total - 1)))
        assertEquals(nowSec - 100 + 4, ks.getReplayWatermark())
    }

    @Test
    fun testRollingBlockDecryptorRejectsTrailingBytesAtFullBlock(): Unit {
        val sc = StreamCipher(ByteArray(32) { 7 }, ByteArray(7) { 8 }, ByteArray(16) { 9 }, 1)
        val fullPt = ByteArray(StreamCipher.CHUNK_PLAINTEXT_MAX) { 0x22 }
        val fullCt = sc.sealBlockAt(0u, isFinal = true, plaintext = fullPt)
        val dec = RollingBlockDecryptor(sc, totalBlocks = 1u, initialBlockIdx = 0u, sink = ByteArrayOutputStream())
        dec.feedSlice(fullCt, fullCt.size)
        try {
            // Extra byte when accumLen == CHUNK_CIPHERTEXT_MAX on final block must throw instead of looping
            dec.feedSlice(byteArrayOf(0x01), 1)
            fail("Expected ERR_STREAM_TRUNCATED on trailing bytes after full final block")
        } catch (se: SyncError) {
            assertEquals(ErrorCode.ERR_STREAM_TRUNCATED, se.code)
        } finally {
            sc.zero()
        }
    }

    @Test
    fun testFilenameSanitizationAndSaveToDirBounds(): Unit {
        val longReserved = "CON." + "a".repeat(220) + ".txt"
        val sanitized = ManifestCodec.sanitizeFilename(longReserved)
        assertTrue(sanitized.startsWith("_CON"))
        assertTrue(sanitized.toByteArray(StandardCharsets.UTF_8).size <= 199)
        assertEquals("blob.bin", ManifestCodec.sanitizeFilename(".."))
        assertEquals("report.pdf", ManifestCodec.sanitizeFilename("../../evil\\dir/re\u202Eport.pdf").replace("port", "port"))

        val tmpDir = Files.createTempDirectory("synctool-kt-save-").toFile()
        try {
            val longName = "x".repeat(195) + ".bin"
            val firstExisting = File(tmpDir, longName).apply { writeBytes(byteArrayOf(1)) }
            assertTrue(firstExisting.isFile)
            val staging = File(tmpDir, "staging.verified").apply { writeBytes(byteArrayOf(2, 3)) }
            val blob = ReceivedBlob(
                descriptor = BlobDescriptor(
                    partId = 1, role = "file", name = longName, mime = "application/octet-stream",
                    size = 2L, sha256 = "0".repeat(64), key = KeysAndAuth.b64uEncode(ByteArray(32) { 1 }),
                ),
                safeFile = staging,
                safeName = longName,
            )
            val saved = blob.saveToDir(tmpDir)
            assertTrue(saved.isFile)
            assertTrue(saved.name.toByteArray(StandardCharsets.UTF_8).size <= 199)
            assertTrue(saved.name.endsWith("_1.bin"))
            assertFalse(staging.exists())
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
