package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.Handshake
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.envelope.BlobInput
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.ParcelInput
import com.yellowdking.synctool.envelope.SyncError
import java.io.File
import java.io.FileOutputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class CrossLangRelayE2ETest {
    private val harness = RelayTestHarness()

    @Before
    fun setUpRelay() = harness.setUpRelay()

    @After
    fun tearDownRelay() = harness.tearDownRelay()

    @Test
    fun testPingClockSkewCalibrationAndTlsPinEnforcement(): Unit = runBlocking {
        val relayProfile = harness.relayProfile
        val wrongPin = "0".repeat(64).let { if (it == relayProfile.spkiPin) "f".repeat(64) else it }
        val badProfile = relayProfile.copy(
            spkiPins = listOf(wrongPin),
            legacySpkiSha256 = wrongPin,
        )
        SyncClient(SyncClientConfig(relay = badProfile, deviceLabel = "WrongPinClient")).use { badClient ->
            try {
                badClient.ping()
                fail("Expected wrong SPKI pin to fail with ERR_TLS_PIN_MISMATCH")
            } catch (se: SyncError) {
                assertEquals(ErrorCode.ERR_TLS_PIN_MISMATCH, se.code)
            }
        }

        val multiPinProfile = relayProfile.copy(
            spkiPins = listOf(wrongPin, relayProfile.spkiPin),
            legacySpkiSha256 = wrongPin,
        )
        SyncClient(SyncClientConfig(relay = multiPinProfile, deviceLabel = "MultiPinClient")).use { okClient ->
            val pingRes = okClient.ping()
            assertEquals(1, pingRes.protoV)
            assertEquals("standard", pingRes.profile)
            assertEquals("disk", pingRes.spoolBackend)

            okClient.setClockOffsetSec(3600L)
            val calibratedPing = okClient.ping()
            assertEquals(1, calibratedPing.protoV)
            assertTrue("Expected calibrated offset near 0, got ${okClient.getClockOffsetSec()}", kotlin.math.abs(okClient.getClockOffsetSec()) < 30L)
        }
        Unit
    }

    @Test
    fun testFlow1AQrOneShotMultiChunk3_2MiB(): Unit = runBlocking {
        val dir = harness.workDir!!
        val relayUri = harness.relayUri
        val payloadSize = 3_355_443
        val payloadBytes = ByteArray(payloadSize) { idx -> ((idx * 37 + 13) and 0xff).toByte() }
        val expectedSha = KeysAndAuth.toLowerHex(KeysAndAuth.sha256(payloadBytes))
        val srcFile = File(dir, "vault_3_2mb.bin")
        FileOutputStream(srcFile).use { it.write(payloadBytes) }

        val aliceTmp = File(dir, "alice-tmp")
        val bobTmp = File(dir, "bob-tmp")
        val outDir = File(dir, "bob-out")

        SyncClient(relayUri = relayUri, appId = "com.yellowdking.gravityssh", deviceLabel = "Alice-PC", tempDir = aliceTmp).use { alice ->
            SyncClient(relayUri = relayUri, appId = "com.yellowdking.gravityssh", deviceLabel = "Bob-Android", tempDir = bobTmp).use { bob ->
                val offerDeferred = CompletableDeferred<OfferReadyInfo>()

                val sendJob = async(Dispatchers.Default) {
                    alice.startOneShotSend(
                        parcel = ParcelInput(
                            schema = "gravityssh.vault.v1",
                            inlinePayload = buildJsonObject {
                                put("hosts_count", JsonPrimitive(12))
                                put("keys_count", JsonPrimitive(3))
                            },
                            blobs = listOf(
                                BlobInput.fromFile(
                                    file = srcFile,
                                    role = "vault_bundle",
                                    name = "vault_bundle.json.gz",
                                    mime = "application/gzip",
                                    encoding = "gzip",
                                )
                            ),
                        ),
                        options = PairOptions(
                            mode = Handshake.MODE_QR_OOB,
                            includeRelay = true,
                            onOfferReady = { offer -> offerDeferred.complete(offer) },
                        ),
                    )
                }

                val offer = withTimeout(15_000L) { offerDeferred.await() }
                assertTrue(offer.pairUri.contains("#s="))

                var savedFile: File? = null
                val received = withTimeout(30_000L) {
                    bob.receiveOneShot(offer.pairUri) { parcel ->
                        assertEquals(1, parcel.blobs.size)
                        savedFile = parcel.blobs[0].saveToDir(outDir)
                    }
                }
                val sendRes = withTimeout(15_000L) { sendJob.await() }

                assertEquals("pipe", sendRes.mode)
                assertEquals(sendRes.msgId, received.manifest.msgId)
                assertEquals("gravityssh.vault.v1", received.manifest.schema)
                assertEquals(payloadSize.toLong(), received.blobs[0].descriptor.size)
                assertEquals(expectedSha, received.blobs[0].descriptor.sha256)
                assertNotNull(savedFile)
                assertArrayEquals(payloadBytes, savedFile!!.readBytes())
            }
        }
        Unit
    }

    @Test
    fun testFlow1BSasOneShotFailClosedAndZeroDeadlockPipeAck(): Unit = runBlocking {
        val dir = harness.workDir!!
        val relayUri = harness.relayUri
        SyncClient(relayUri = relayUri, appId = "com.yellowdking.gravityssh", deviceLabel = "Sender-SAS-OneShot", tempDir = File(dir, "s-tmp")).use { sender ->
            SyncClient(relayUri = relayUri, appId = "com.yellowdking.gravityssh", deviceLabel = "Receiver-SAS-OneShot", tempDir = File(dir, "r-tmp")).use { receiver ->
                supervisorScope {
                    val codeDef = CompletableDeferred<String>()
                    val sendJob = async(Dispatchers.Default) {
                        sender.startOneShotSend(
                            parcel = ParcelInput.text("com.yellowdking.gravityssh", "should-never-send"),
                            options = PairOptions(
                                mode = Handshake.MODE_COMMIT_SAS,
                                onOfferReady = { codeDef.complete(it.displayCode) },
                                onSASInput = { "000000" },
                            ),
                        )
                    }
                    val code = withTimeout(10_000L) { codeDef.await() }
                    try {
                        receiver.receiveOneShot(
                            pairInput = code,
                            options = ReceiveOptions(onSASDisplay = null, onSASConfirm = null),
                        )
                        fail("Expected receiveOneShot in mode=2 with onSASConfirm=null to fail closed")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_SAS_MISMATCH, se.code)
                    }
                    try {
                        withTimeout(10_000L) { sendJob.await() }
                        fail("Expected startOneShotSend to observe room burn")
                    } catch (se: SyncError) {
                        assertTrue(se.code == ErrorCode.ERR_ROOM_BURNED || se.code == ErrorCode.ERR_NOT_FOUND)
                    }
                }

                val codeDef = CompletableDeferred<String>()
                val sasFromConfirm = CompletableDeferred<String>()
                val sendJob = async(Dispatchers.Default) {
                    sender.startOneShotSend(
                        parcel = ParcelInput.text("com.yellowdking.gravityssh", "sas-oneshot-payload"),
                        options = PairOptions(
                            mode = Handshake.MODE_COMMIT_SAS,
                            onOfferReady = { codeDef.complete(it.displayCode) },
                            onSASInput = { withTimeout(10_000L) { sasFromConfirm.await() } },
                        ),
                    )
                }
                val code = withTimeout(10_000L) { codeDef.await() }
                val received = withTimeout(15_000L) {
                    receiver.receiveOneShot(
                        pairInput = code,
                        options = ReceiveOptions(
                            onSASDisplay = null,
                            onSASConfirm = { sas ->
                                sasFromConfirm.complete(sas)
                                sas.length == 6
                            },
                        ),
                    )
                }
                val sendRes = withTimeout(15_000L) { sendJob.await() }
                assertEquals("pipe", sendRes.mode)
                assertEquals(sendRes.msgId, received.manifest.msgId)
            }
        }
        Unit
    }
}
