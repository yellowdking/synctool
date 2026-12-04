package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.Handshake
import com.yellowdking.synctool.envelope.BlobInput
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.MemoryKeyStore
import com.yellowdking.synctool.envelope.ParcelInput
import com.yellowdking.synctool.envelope.SyncError
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class CrossLangRelayFlow2E2ETest {
    private val harness = RelayTestHarness()

    @Before
    fun setUpRelay() = harness.setUpRelay()

    @After
    fun tearDownRelay() = harness.tearDownRelay()

    @Test
    fun testFlow1BSasBindFailClosedAndMutualSuccessPlusFlow2ModeBSpoolBurn(): Unit = runBlocking {
        val dir = harness.workDir!!
        val relayProfile = harness.relayProfile
        val aliceKs = MemoryKeyStore()
        val bobKs = MemoryKeyStore()
        val charlieKs = MemoryKeyStore()

        SyncClient(
            SyncClientConfig(
                relay = relayProfile,
                keyStore = aliceKs,
                appId = "com.yellowdking.gravityssh",
                deviceLabel = "Alice-Desktop",
                tempDir = File(dir, "alice-sas-tmp"),
            )
        ).use { alice ->
            SyncClient(
                SyncClientConfig(
                    relay = relayProfile,
                    keyStore = bobKs,
                    appId = "com.yellowdking.gravityssh",
                    deviceLabel = "Bob-Phone",
                    tempDir = File(dir, "bob-sas-tmp"),
                )
            ).use { bob ->
                supervisorScope {
                    val nullRoomDeferred = CompletableDeferred<String>()
                    val nullInitJob = async(Dispatchers.Default) {
                        alice.initiateDeviceBind(
                            PairOptions(
                                mode = Handshake.MODE_COMMIT_SAS,
                                onOfferReady = { info -> nullRoomDeferred.complete(info.displayCode) },
                                onSASInput = { "000000" },
                            )
                        )
                    }
                    val nullCode = withTimeout(10_000L) { nullRoomDeferred.await() }
                    try {
                        bob.acceptDeviceBind(
                            pairInput = nullCode,
                            options = PairOptions(
                                mode = Handshake.MODE_COMMIT_SAS,
                                onSASDisplay = { _ -> },
                                onSASConfirm = null,
                            ),
                        )
                        fail("Expected missing Responder onSASConfirm to fail closed immediately with ERR_SAS_MISMATCH")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_SAS_MISMATCH, se.code)
                    }
                    assertTrue(bobKs.listDevices().isEmpty())
                    try {
                        withTimeout(10_000L) { nullInitJob.await() }
                        fail("Expected Initiator to observe room burn when Responder failed upfront null gate")
                    } catch (se: SyncError) {
                        assertTrue(se.code == ErrorCode.ERR_ROOM_BURNED || se.code == ErrorCode.ERR_NOT_FOUND)
                    }
                }

                supervisorScope {
                    val negRoomDeferred = CompletableDeferred<String>()
                    val negSasDeferred = CompletableDeferred<String>()

                    val negInitiatorJob = async(Dispatchers.Default) {
                        alice.initiateDeviceBind(
                            PairOptions(
                                mode = Handshake.MODE_COMMIT_SAS,
                                onOfferReady = { info -> negRoomDeferred.complete(info.displayCode) },
                                onSASInput = { withTimeout(10_000L) { negSasDeferred.await() } },
                            )
                        )
                    }

                    val negCode = withTimeout(10_000L) { negRoomDeferred.await() }
                    try {
                        bob.acceptDeviceBind(
                            pairInput = negCode,
                            options = PairOptions(
                                mode = Handshake.MODE_COMMIT_SAS,
                                onSASDisplay = null,
                                onSASConfirm = { sas ->
                                    negSasDeferred.complete(sas)
                                    false
                                },
                            ),
                        )
                        fail("Expected Responder SAS rejection to throw ERR_SAS_MISMATCH")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_SAS_MISMATCH, se.code)
                    }

                    assertTrue("Responder must NOT save peer DeviceCard when onSASConfirm returns false", bobKs.listDevices().isEmpty())

                    try {
                        withTimeout(10_000L) { negInitiatorJob.await() }
                        fail("Expected Initiator to fail when Responder burned room on SAS rejection")
                    } catch (se: SyncError) {
                        assertTrue(se.code == ErrorCode.ERR_ROOM_BURNED || se.code == ErrorCode.ERR_NOT_FOUND || se.code == ErrorCode.ERR_SAS_MISMATCH)
                    }
                }

                val posRoomDeferred = CompletableDeferred<String>()
                val posSasFromConfirmDeferred = CompletableDeferred<String>()

                val posInitiatorJob = async(Dispatchers.Default) {
                    alice.initiateDeviceBind(
                        PairOptions(
                            mode = Handshake.MODE_COMMIT_SAS,
                            onOfferReady = { info -> posRoomDeferred.complete(info.displayCode) },
                            onSASInput = { withTimeout(10_000L) { posSasFromConfirmDeferred.await() } },
                        )
                    )
                }

                val posCode = withTimeout(10_000L) { posRoomDeferred.await() }
                val aliceCardOnBob = withTimeout(15_000L) {
                    bob.acceptDeviceBind(
                        pairInput = posCode,
                        options = PairOptions(
                            mode = Handshake.MODE_COMMIT_SAS,
                            onSASDisplay = null,
                            onSASConfirm = { sas ->
                                posSasFromConfirmDeferred.complete(sas)
                                sas.length == 6
                            },
                        ),
                    )
                }
                val bobCardOnAlice = withTimeout(15_000L) { posInitiatorJob.await() }

                assertEquals(alice.getIdentity().deviceId, aliceCardOnBob.deviceId)
                assertEquals(bob.getIdentity().deviceId, bobCardOnAlice.deviceId)
                assertTrue(bobCardOnAlice.mailboxId.isNotEmpty())
                assertTrue(bobCardOnAlice.outboundDepositToken.isNotEmpty())

                SyncClient(
                    SyncClientConfig(
                        relay = relayProfile,
                        keyStore = charlieKs,
                        appId = "com.yellowdking.gravityssh",
                        deviceLabel = "Charlie-Tablet",
                        tempDir = File(dir, "charlie-tmp"),
                    )
                ).use { charlie ->
                    val qrOffer = CompletableDeferred<String>()
                    val charliePairJob = async(Dispatchers.Default) {
                        charlie.initiateDeviceBind(
                            PairOptions(
                                mode = Handshake.MODE_QR_OOB,
                                onOfferReady = { qrOffer.complete(it.pairUri) },
                            )
                        )
                    }
                    bob.acceptDeviceBind(withTimeout(10_000L) { qrOffer.await() })
                    val bobOnCharlie = withTimeout(10_000L) { charliePairJob.await() }

                    val watchEventDeferred = CompletableDeferred<InboxWatchEvent>()
                    val watchJob = async(Dispatchers.Default) {
                        bob.watchInbox { ev ->
                            watchEventDeferred.complete(ev)
                            throw CancellationException("received expected watch event")
                        }
                    }
                    delay(200L)

                    val blobBytes = ByteArray(150_000) { i -> ((i * 19 + 5) and 0xff).toByte() }
                    val sendRes = alice.sendToPeer(
                        targetDeviceId = bobCardOnAlice.deviceId,
                        parcel = ParcelInput(
                            schema = "gravityssh.vault.v1",
                            inlinePayload = buildJsonObject { put("summary", JsonPrimitive("2-phase-test")) },
                            blobs = listOf(
                                BlobInput.fromBytes(
                                    bytes = blobBytes,
                                    name = "vault_bundle.json.gz",
                                    role = "vault_bundle",
                                    mime = "application/gzip",
                                    encoding = "gzip",
                                )
                            ),
                        ),
                    )
                    assertEquals("spool", sendRes.mode)
                    assertTrue(sendRes.itemId.startsWith("itm_"))

                    val watched = withTimeout(10_000L) { watchEventDeferred.await() }
                    assertEquals(sendRes.itemId, watched.itemId)
                    watchJob.cancelAndJoin()

                    val inbox1 = bob.listInbox()
                    assertEquals(1, inbox1.size)
                    assertFalse(inbox1[0].cached)
                    assertEquals(sendRes.itemId, inbox1[0].itemId)

                    val inbox2 = bob.listInbox(filterAppId = "com.yellowdking.gravityssh")
                    assertEquals(1, inbox2.size)
                    assertTrue(inbox2[0].cached)

                    try {
                        bob.fetchParcel(itemId = sendRes.itemId, appId = "com.other.app", autoAck = false)
                        fail("Expected mismatched appId to fail in fetchParcel")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_MANIFEST_INVALID, se.code)
                    }

                    val fetched = bob.fetchParcel(
                        itemId = sendRes.itemId,
                        appId = "com.yellowdking.gravityssh",
                        autoAck = false,
                    )
                    assertEquals(sendRes.msgId, fetched.manifest.msgId)
                    assertEquals(1, fetched.blobs.size)
                    assertArrayEquals(blobBytes, fetched.blobs[0].readBytesVerified())

                    assertEquals(1, bob.listInbox().size)

                    bob.ackItem(sendRes.itemId)
                    bob.ackItem(sendRes.itemId)

                    assertTrue(bob.listInbox().isEmpty())
                    try {
                        bob.fetchParcel(itemId = sendRes.itemId, autoAck = false)
                        fail("Expected burned item to return ERR_NOT_FOUND")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_NOT_FOUND, se.code)
                    }

                    bob.revokeDevice(aliceCardOnBob.deviceId)
                    try {
                        alice.sendToPeer(bobCardOnAlice.deviceId, ParcelInput.text("com.yellowdking.gravityssh", "revoked-push"))
                        fail("Expected revoked Alice deposit token to fail with ERR_UNAUTHORIZED_TOKEN")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_UNAUTHORIZED_TOKEN, se.code)
                    }

                    val charlieSend = charlie.sendToPeer(
                        bobOnCharlie.deviceId,
                        ParcelInput.text("com.yellowdking.gravityssh", "charlie-still-trusted"),
                    )
                    assertEquals("spool", charlieSend.mode)
                    assertEquals(1, bob.listInbox().size)
                    assertTrue(bob.listInbox()[0].cached)

                    val charlieId = charlie.getIdentity().deviceId
                    val deadPort = harness.findFreePort()
                    val offlineProfile = relayProfile.copy(
                        endpoint = "https://127.0.0.1:$deadPort",
                    )
                    SyncClient(
                        SyncClientConfig(
                            relay = offlineProfile,
                            keyStore = bobKs,
                            appId = "com.yellowdking.gravityssh",
                            deviceLabel = "Bob-Phone-Offline",
                            tempDir = File(dir, "bob-offline-tmp"),
                        )
                    ).use { offlineBob ->
                        try {
                            offlineBob.revokeDevice(charlieId)
                            fail("Expected offline revokeDevice to fail on unreachable endpoint after saving local tombstone")
                        } catch (se: SyncError) {
                            assertEquals(ErrorCode.ERR_RELAY_UNREACHABLE, se.code)
                        }
                    }

                    assertTrue("Active listDevices() must exclude offline-revoked peer", bobKs.listDevices().none { it.deviceId == charlieId })
                    val tombstone = bobKs.getDevice(charlieId)
                    assertNotNull("Tombstone must remain in KeyStore until online token deletion succeeds", tombstone)
                    assertTrue(tombstone!!.revoked)
                    assertTrue(tombstone.pendingTokenDelete)
                    assertTrue(bobKs.listPendingTokenDeletes().isNotEmpty())

                    assertTrue("listInbox must exclude items from newly revoked sender", bob.listInbox().isEmpty())
                    assertNull("Revoked sender cached manifest must be evicted on listInbox failure", bobKs.getCachedManifest(charlieSend.itemId))

                    assertTrue(bob.syncMailbox())
                    assertNull("Tombstone must be deleted once syncMailbox() completes token deletion", bobKs.getDevice(charlieId))
                    assertTrue("Pending token delete queue must be empty after syncMailbox()", bobKs.listPendingTokenDeletes().isEmpty())

                    try {
                        charlie.sendToPeer(bobOnCharlie.deviceId, ParcelInput.text("com.yellowdking.gravityssh", "after-offline-revoke-sync"))
                        fail("Expected Charlie's deposit token to be deleted on relay after Bob's syncMailbox() retry")
                    } catch (se: SyncError) {
                        assertEquals(ErrorCode.ERR_UNAUTHORIZED_TOKEN, se.code)
                    }
                }
            }
        }
        Unit
    }
}
