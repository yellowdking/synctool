package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.DeviceKeys
import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.crypto.MailboxKeys
import com.yellowdking.synctool.envelope.DeviceCard
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.KeyStore
import com.yellowdking.synctool.envelope.Manifest
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.MemoryKeyStore
import com.yellowdking.synctool.envelope.ParcelInput
import com.yellowdking.synctool.envelope.ReceivedParcel
import com.yellowdking.synctool.envelope.RelayCertExpiringEvent
import com.yellowdking.synctool.envelope.RelayProfile
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.SyncUri
import com.yellowdking.synctool.envelope.TransferEvent
import java.io.Closeable
import java.io.File
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Canonical pure-JVM / Android-compatible `synctool-v1` SDK client.
 */
class SyncClient(
    private val config: SyncClientConfig,
) : Closeable {

    constructor(
        relayUri: String,
        keyStore: KeyStore = MemoryKeyStore(),
        appId: String = "synctool.sdk",
        deviceLabel: String = "",
        platform: String = SyncClientConfig.defaultPlatform(),
        tempDir: File? = null,
        onCertExpiring: ((RelayCertExpiringEvent) -> Unit)? = null,
        httpClient: okhttp3.OkHttpClient? = null,
    ) : this(
        SyncClientConfig(
            relay = SyncUri.parseRelayUri(relayUri),
            keyStore = keyStore,
            appId = appId,
            deviceLabel = deviceLabel,
            platform = platform,
            tempDir = tempDir,
            onCertExpiring = onCertExpiring,
            httpClient = httpClient,
        )
    )

    internal val transport: SyncTransport = SyncTransport(config.relay, config.httpClient)
    val keyStore: KeyStore = config.keyStore
    val appId: String = config.appId.ifBlank { "synctool.sdk" }
    val platform: String = config.platform.ifBlank { SyncClientConfig.defaultPlatform() }

    private val initMutex = Mutex()
    private var deviceKeysInternal: DeviceKeys? = null
    private var mailboxKeysInternal: MailboxKeys? = null
    private var resolvedLabelInternal: String = config.deviceLabel.trim()
    private var resolvedTempDirInternal: File? = config.tempDir

    private val closed = AtomicBoolean(false)
    private val activeCalls = AtomicInteger(0)

    internal val createdMsgDirs = LinkedHashSet<File>()

    internal val inFlightMutex = Mutex()
    internal val inFlightMsgIds = HashSet<String>()

    // Tracks verified (msgId, createdAt) for two-step fetchParcel(..., autoAck=false) -> ackItem(itemId)
    internal val pendingAckItems = ConcurrentHashMap<String, Pair<String, Long>>()

    val relayProfile: RelayProfile
        get() = transport.profile

    fun getClockOffsetSec(): Long = transport.getClockOffsetSec()

    fun setClockOffsetSec(offsetSec: Long) {
        transport.setClockOffsetSec(offsetSec)
    }

    internal data class InitializedState(
        val deviceKeys: DeviceKeys,
        val mailboxKeys: MailboxKeys,
        val deviceLabel: String,
        val tempDir: File,
    )

    internal suspend fun ensureInitialized(): InitializedState {
        initMutex.withLock {
            if (closed.get()) {
                throw SyncError(ErrorCode.ERR_CANCELLED, rawMessage = "SyncClient is closed")
            }
            val existingDk = deviceKeysInternal
            val existingMk = mailboxKeysInternal
            val existingTmp = resolvedTempDirInternal
            if (existingDk != null && existingMk != null && existingTmp != null) {
                return InitializedState(existingDk, existingMk, resolvedLabelInternal, existingTmp)
            }

            val seed = keyStore.loadOrCreateMasterSeed()
            val dk = try {
                KeysAndAuth.deriveDeviceKeys(seed)
            } catch (e: Exception) {
                throw SyncError(ErrorCode.ERR_KEYSTORE_ERROR, rawMessage = "derive device keys", rawCause = e)
            } finally {
                KeysAndAuth.zeroBytes(seed)
            }
            val mk = try {
                dk.deriveMailboxKeys(transport.profile.relayId)
            } catch (e: Exception) {
                dk.zero()
                throw SyncError(ErrorCode.ERR_KEYSTORE_ERROR, rawMessage = "derive mailbox keys", rawCause = e)
            }

            if (resolvedLabelInternal.isEmpty()) {
                val stored = keyStore.getLocalLabel()?.trim().orEmpty()
                resolvedLabelInternal = when {
                    stored.isNotEmpty() -> stored
                    else -> runCatching { InetAddress.getLocalHost().hostName?.trim().orEmpty() }
                        .getOrDefault("")
                        .ifEmpty { "synctool-device" }
                }
            }

            val tmp = resolvedTempDirInternal ?: File(
                System.getProperty("java.io.tmpdir", "."),
                "synctool-tmp-${dk.deviceId.take(12)}",
            )

            deviceKeysInternal = dk
            mailboxKeysInternal = mk
            resolvedTempDirInternal = tmp
            return InitializedState(dk, mk, resolvedLabelInternal, tmp)
        }
    }

    internal suspend inline fun <T> withActiveCall(crossinline block: suspend () -> T): T {
        if (closed.get()) {
            throw SyncError(ErrorCode.ERR_CANCELLED, rawMessage = "SyncClient is closed")
        }
        activeCalls.incrementAndGet()
        try {
            if (closed.get()) {
                throw SyncError(ErrorCode.ERR_CANCELLED, rawMessage = "SyncClient is closed")
            }
            return block()
        } finally {
            activeCalls.decrementAndGet()
        }
    }

    suspend fun getIdentity(): DeviceIdentity = withActiveCall {
        val st = ensureInitialized()
        DeviceIdentity(
            deviceId = st.deviceKeys.deviceId,
            label = st.deviceLabel,
            signPkB64u = KeysAndAuth.b64uEncode(st.deviceKeys.signPub),
            kemPkB64u = KeysAndAuth.b64uEncode(st.deviceKeys.kemPubBytes),
            mailboxId = st.mailboxKeys.mailboxId,
            relayId = transport.profile.relayId,
        )
    }

    // --- System Probe & Capabilities ---

    suspend fun ping(): PingResult = withActiveCall {
        val startNs = System.nanoTime()
        val resp = transport.doControl("GET", "/v1/ping")
        val parsed = try {
            ManifestCodec.json.decodeFromString(
                PingResult.serializer(),
                String(resp.body, StandardCharsets.UTF_8),
            )
        } catch (e: Exception) {
            throw SyncError(
                code = ErrorCode.ERR_BAD_REQUEST,
                httpStatus = resp.statusCode,
                rawMessage = "decode ping response",
                rawCause = e,
            )
        }
        val rttMs = (System.nanoTime() - startNs) / 1_000_000L
        val offset = parsed.serverTs - (System.currentTimeMillis() / 1000L)
        checkCertRotation(parsed.certExpiresAt, parsed.certRotateRecommended)
        parsed.copy(rttMs = rttMs, clockOffsetSec = offset)
    }

    suspend fun capabilities(): RelayCaps = withActiveCall {
        val resp = transport.doControl("GET", "/v1/caps")
        val parsed = try {
            ManifestCodec.json.decodeFromString(
                RelayCaps.serializer(),
                String(resp.body, StandardCharsets.UTF_8),
            )
        } catch (e: Exception) {
            throw SyncError(
                code = ErrorCode.ERR_BAD_REQUEST,
                httpStatus = resp.statusCode,
                rawMessage = "decode caps response",
                rawCause = e,
            )
        }
        checkCertRotation(parsed.certExpiresAt, parsed.certRotateRecommended)
        parsed
    }

    internal fun checkCertRotation(expiresAt: Long, recommended: Boolean) {
        val cb = config.onCertExpiring ?: return
        if (expiresAt <= 0L) return
        val remSec = expiresAt - (System.currentTimeMillis() / 1000L)
        val days = (remSec / 86_400L).toInt().coerceAtLeast(0)
        if (recommended || days < 30) {
            val sev = if (days <= 7) "urgent" else "warning"
            cb(
                RelayCertExpiringEvent(
                    relayId = transport.profile.relayId,
                    expiresAt = expiresAt,
                    daysRemaining = days,
                    severity = sev,
                )
            )
        }
    }

    // --- Mode A: Flow 1 Device Binding & One-Shot Streaming ---

    suspend fun initiateDeviceBind(options: PairOptions = PairOptions()): DeviceCard = withActiveCall {
        val st = ensureInitialized()
        initiateDeviceBindInternal(st, options)
    }

    suspend fun startDeviceBind(options: PairOptions = PairOptions()): DeviceCard = initiateDeviceBind(options)

    suspend fun acceptDeviceBind(pairInput: String, options: PairOptions = PairOptions()): DeviceCard = withActiveCall {
        val st = ensureInitialized()
        acceptDeviceBindInternal(st, pairInput, options)
    }

    suspend fun startOneShotSend(parcel: ParcelInput, options: PairOptions = PairOptions()): SendResult = withActiveCall {
        val st = ensureInitialized()
        startOneShotSendInternal(st, parcel, options)
    }

    suspend fun receiveOneShot(
        pairInput: String,
        options: ReceiveOptions = ReceiveOptions(),
        handler: (suspend (ReceivedParcel) -> Unit)? = null,
    ): ReceivedParcel = receiveFromRoom(pairInput, options, handler)

    suspend fun receiveDirect(
        pairInput: String,
        options: ReceiveOptions = ReceiveOptions(),
        handler: (suspend (ReceivedParcel) -> Unit)? = null,
    ): ReceivedParcel = receiveFromRoom(pairInput, options, handler)

    suspend fun receiveFromRoom(
        pairInput: String,
        options: ReceiveOptions = ReceiveOptions(),
        handler: (suspend (ReceivedParcel) -> Unit)? = null,
    ): ReceivedParcel = withActiveCall {
        val st = ensureInitialized()
        receiveFromRoomInternal(st, pairInput, options, handler)
    }

    // --- Mode B: Blinded Mailboxes, 0-RTT Spool, Two-Phase Inbox, Watch & Revoke ---

    suspend fun registerMailbox(): MailboxRegisterResponse = withActiveCall {
        val st = ensureInitialized()
        syncMailboxInternal(st)
    }

    /**
     * Idempotently registers this device's blinded mailbox and restores all active non-revoked
     * peer `deposit_token` hashes. Gracefully returns `false` without throwing when the relay
     * runs with `--spool=off` (`403 ERR_SPOOL_DISABLED`).
     */
    suspend fun syncMailbox(): Boolean = withActiveCall {
        val st = ensureInitialized()
        syncMailboxInternal(st).registered
    }

    suspend fun sendToPeer(
        targetDeviceId: String,
        parcel: ParcelInput,
        options: SendOptions = SendOptions(),
    ): SendResult = withActiveCall {
        val st = ensureInitialized()
        sendToPeerInternal(st, targetDeviceId, parcel, options)
    }

    suspend fun sendToDevice(
        targetDeviceId: String,
        parcel: ParcelInput,
        options: SendOptions = SendOptions(),
    ): SendResult = sendToPeer(targetDeviceId, parcel, options)

    /**
     * Phase 1 Two-Phase Inbox Listing:
     * Strictly verifies `SealedHeader` (`Open0RTTHeader`, `!card.revoked`, `hasSeenMsgId`, freshness window)
     * BEFORE returning any cached `Manifest` (`ST-P0-3`), preventing revoked sender leaks and `item_id` substitution.
     */
    suspend fun listInbox(filterAppId: String? = null): List<InboxPreview> = withActiveCall {
        val st = ensureInitialized()
        listInboxInternal(st, filterAppId)
    }

    /**
     * Phase 2 Resumable Parcel Pull (callback style — auto-ACKs after `handler` succeeds unless `options.autoAck == false`).
     */
    suspend fun fetchParcel(
        itemId: String,
        options: ReceiveOptions = ReceiveOptions(),
        handler: suspend (ReceivedParcel) -> Unit,
    ): Manifest = withActiveCall {
        val parcel = fetchParcelInternal(itemId = itemId, options = options, handler = handler)
        parcel.manifest
    }

    /**
     * Phase 2 Resumable Parcel Pull (direct suspend return style — defaults to `autoAck = false` so callers can
     * inspect/import `ReceivedParcel` and then call `ackItem(itemId)` to physically burn the relay copy).
     */
    suspend fun fetchParcel(
        itemId: String,
        appId: String? = null,
        autoAck: Boolean = false,
        onProgress: ((TransferEvent) -> Unit)? = null,
    ): ReceivedParcel = withActiveCall {
        fetchParcelInternal(
            itemId = itemId,
            options = ReceiveOptions(
                onProgress = onProgress,
                appId = appId,
                autoAck = autoAck,
            ),
            handler = null,
        )
    }

    /**
     * Sends an Ed25519-signed `POST /v1/spool/{itemId}/ack` to physically burn the spooled item on the relay,
     * recording `seen_msg_ids` (if tracked from `fetchParcel`) and evicting local Manifest cache.
     * Treats `404 ERR_NOT_FOUND` idempotently as already burned.
     */
    suspend fun ackItem(itemId: String): Unit = withActiveCall {
        val st = ensureInitialized()
        ackItemInternal(st, itemId)
    }

    /**
     * Subscribes to foreground mailbox events via SSE (`60s` read-idle timeout, `90s` server reconnect rotation)
     * with automatic `20s` Long-Poll fallback, `sinceTs - 1` same-second boundary protection, bounded 4,096-entry
     * FIFO dedup, and exponential backoff (`250ms -> 5s`).
     */
    fun watchInbox(initialSinceTs: Long? = null): Flow<InboxWatchEvent> = flow {
        watchInboxInternal(initialSinceTs) { ev ->
            emit(ev)
        }
    }

    suspend fun watchInbox(
        initialSinceTs: Long? = null,
        onEvent: suspend (InboxWatchEvent) -> Unit,
    ): Unit = withActiveCall {
        watchInboxInternal(initialSinceTs, onEvent)
    }

    /**
     * Two-Phase Precision Single-Device Revocation (`ST-P1-8`).
     */
    suspend fun revokeDevice(deviceId: String): Unit = withActiveCall {
        val st = ensureInitialized()
        revokeDeviceInternal(st, deviceId)
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        transport.close()
        var spins = 0
        while (activeCalls.get() > 0 && spins < 200) {
            try {
                Thread.sleep(5)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
            spins++
        }
        deviceKeysInternal?.zero()
        mailboxKeysInternal?.zero()
        deviceKeysInternal = null
        mailboxKeysInternal = null
        pendingAckItems.clear()
        val dirsSnapshot = synchronized(createdMsgDirs) {
            val copy = createdMsgDirs.toList()
            createdMsgDirs.clear()
            copy
        }
        for (dir in dirsSnapshot) {
            runCatching { dir.deleteRecursively() }
        }
    }

    internal fun trackMsgDir(dir: File) {
        synchronized(createdMsgDirs) {
            if (createdMsgDirs.size >= 256) {
                createdMsgDirs.removeAll { !it.exists() }
            }
            createdMsgDirs.add(dir)
        }
    }
}
