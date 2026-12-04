import Foundation

internal final class TempDirTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var dirs: Set<URL> = []

    func track(_ dir: URL) {
        lock.lock()
        if dirs.count >= 128 {
            dirs = dirs.filter { FileManager.default.fileExists(atPath: $0.path) }
        }
        dirs.insert(dir)
        lock.unlock()
    }

    func untrack(_ dir: URL) {
        lock.lock()
        dirs.remove(dir)
        lock.unlock()
    }

    func cleanupAll() {
        lock.lock()
        let snapshot = dirs
        dirs.removeAll()
        lock.unlock()
        for dir in snapshot {
            try? FileManager.default.removeItem(at: dir)
        }
    }
}

// MARK: - Canonical `SyncClient` Actor

public actor SyncClient {
    internal struct InitializedState: Sendable {
        let deviceKeys: DeviceKeys, mailboxKeys: MailboxKeys, deviceLabel: String, tempDir: URL
    }

    private let config: SyncClientConfig
    internal nonisolated let transport: SyncTransport
    internal nonisolated let tempDirTracker = TempDirTracker()
    public nonisolated let keyStore: any SyncKeyStore
    public nonisolated let appId: String
    public nonisolated let platform: String
    public nonisolated var relayProfile: RelayProfile { transport.profile }

    private var initializedState: InitializedState?
    private var initTask: Task<InitializedState, Error>?
    private var isClosed: Bool = false
    internal var inFlightMsgIds: Set<String> = []
    internal var pendingAckItems: [String: (msgId: String, createdAt: Int64)] = [:]

    public init(config: SyncClientConfig) throws {
        self.config = config
        self.transport = try SyncTransport(rawProfile: config.relay)
        let cleanApp = config.appId.trimmingCharacters(in: .whitespacesAndNewlines)
        self.appId = cleanApp.isEmpty ? "synctool.sdk" : cleanApp
        let cleanPlat = config.platform.trimmingCharacters(in: .whitespacesAndNewlines)
        self.platform = cleanPlat.isEmpty ? SyncClientConfig.defaultPlatform() : cleanPlat
        self.keyStore = config.keyStore
    }

    public init(
        relay: RelayProfile, keyStore: any SyncKeyStore = MemoryKeyStore(), appId: String = "synctool.sdk",
        deviceLabel: String = "", platform: String = SyncClientConfig.defaultPlatform(), tempDir: URL? = nil,
        onCertExpiring: (@Sendable (RelayCertExpiringEvent) -> Void)? = nil
    ) throws {
        try self.init(config: SyncClientConfig(relay: relay, keyStore: keyStore, appId: appId, deviceLabel: deviceLabel, platform: platform, tempDir: tempDir, onCertExpiring: onCertExpiring))
    }

    public init(
        relayUri: String, keyStore: any SyncKeyStore = MemoryKeyStore(), appId: String = "synctool.sdk",
        deviceLabel: String = "", platform: String = SyncClientConfig.defaultPlatform(), tempDir: URL? = nil,
        onCertExpiring: (@Sendable (RelayCertExpiringEvent) -> Void)? = nil
    ) throws {
        try self.init(relay: try SyncUri.parseRelayUri(relayUri), keyStore: keyStore, appId: appId, deviceLabel: deviceLabel, platform: platform, tempDir: tempDir, onCertExpiring: onCertExpiring)
    }

    deinit {
        transport.close()
        tempDirTracker.cleanupAll()
    }

    public nonisolated func getClockOffsetSec() -> Int64 { transport.getClockOffsetSec() }
    public nonisolated func setClockOffsetSec(_ offsetSec: Int64) { transport.setClockOffsetSec(offsetSec) }

    internal func checkOpen() throws {
        if isClosed { throw SyncError(code: .errCancelled, message: "SyncClient is closed") }
    }

    internal func ensureInitialized() async throws -> InitializedState {
        try checkOpen()
        if let st = initializedState { return st }
        if let pending = initTask { return try await pending.value }
        let cfgLabel = config.deviceLabel.trimmingCharacters(in: .whitespacesAndNewlines), cfgTemp = config.tempDir
        let ks = keyStore, relayId = transport.profile.relayId
        let task = Task<InitializedState, Error> {
            let dk = try DeviceKeys.fromMasterSeed(try await ks.loadOrCreateMasterSeed())
            let mk = try dk.deriveMailboxKeys(relayId: relayId)
            var label = cfgLabel
            if label.isEmpty {
                let stored = (try await ks.getLocalLabel())?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                label = !stored.isEmpty ? stored : (ProcessInfo.processInfo.hostName.isEmpty ? "synctool-device" : ProcessInfo.processInfo.hostName)
            }
            if label.unicodeScalars.count > 64 { label = String(label.unicodeScalars.prefix(64)) }
            let tmp = cfgTemp ?? FileManager.default.temporaryDirectory.appendingPathComponent("synctool-tmp-\(dk.deviceId.prefix(12))", isDirectory: true)
            return InitializedState(deviceKeys: dk, mailboxKeys: mk, deviceLabel: label, tempDir: tmp)
        }
        initTask = task
        do {
            let st = try await task.value; try checkOpen(); initializedState = st; initTask = nil; return st
        } catch { initTask = nil; throw error }
    }

    public func getIdentity() async throws -> DeviceIdentity {
        let st = try await ensureInitialized()
        return DeviceIdentity(
            deviceId: st.deviceKeys.deviceId, label: st.deviceLabel,
            signPkB64u: SyncCrypto.b64uEncode(st.deviceKeys.sigPk), kemPkB64u: SyncCrypto.b64uEncode(st.deviceKeys.kemPk),
            mailboxId: st.mailboxKeys.mailboxId, relayId: transport.profile.relayId
        )
    }

    public func ping() async throws -> PingResult {
        try checkOpen()
        let start = DispatchTime.now().uptimeNanoseconds
        let resp = try await transport.doControl(method: "GET", pathAndQuery: "/v1/ping")
        guard var parsed = try? JSONDecoder().decode(PingResult.self, from: resp.body) else {
            throw SyncError(code: .errBadRequest, message: "decode ping response failed", httpStatus: resp.statusCode)
        }
        parsed.rttMs = Int64((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
        parsed.clockOffsetSec = parsed.serverTs - Int64(Date().timeIntervalSince1970)
        checkCertRotation(expiresAt: parsed.certExpiresAt, recommended: parsed.certRotateRecommended)
        return parsed
    }

    public func capabilities() async throws -> RelayCaps {
        try checkOpen()
        let resp = try await transport.doControl(method: "GET", pathAndQuery: "/v1/caps")
        guard let parsed = try? JSONDecoder().decode(RelayCaps.self, from: resp.body) else {
            throw SyncError(code: .errBadRequest, message: "decode caps response failed", httpStatus: resp.statusCode)
        }
        checkCertRotation(expiresAt: parsed.certExpiresAt, recommended: parsed.certRotateRecommended)
        return parsed
    }

    private func checkCertRotation(expiresAt: Int64, recommended: Bool) {
        guard let cb = config.onCertExpiring, expiresAt > 0 else { return }
        let days = Int((expiresAt - Int64(Date().timeIntervalSince1970)) / 86_400)
        if recommended || days < 30 {
            cb(RelayCertExpiringEvent(relayId: transport.profile.relayId, expiresAt: expiresAt, daysRemaining: days, severity: days <= 7 ? "urgent" : "warning"))
        }
    }

    public func initiateDeviceBind(options: PairOptions = PairOptions()) async throws -> DeviceCard { try await initiateDeviceBindInternal(options: options) }
    public func startDeviceBind(options: PairOptions = PairOptions()) async throws -> DeviceCard { try await initiateDeviceBindInternal(options: options) }
    public func acceptDeviceBind(pairInput: String, options: PairOptions = PairOptions()) async throws -> DeviceCard { try await acceptDeviceBindInternal(pairInput: pairInput, options: options) }
    public func startOneShotSend(parcel: ParcelInput, options: PairOptions = PairOptions()) async throws -> SendResult { try await startOneShotSendInternal(parcel: parcel, options: options) }

    public func receiveOneShot(pairInput: String, options: ReceiveOptions = ReceiveOptions(), handler: (@Sendable (ReceivedParcel) async throws -> Void)? = nil) async throws -> ReceivedParcel {
        try await receiveFromRoomInternal(pairInput: pairInput, options: options, handler: handler)
    }
    public func receiveDirect(pairInput: String, options: ReceiveOptions = ReceiveOptions(), handler: (@Sendable (ReceivedParcel) async throws -> Void)? = nil) async throws -> ReceivedParcel {
        try await receiveFromRoomInternal(pairInput: pairInput, options: options, handler: handler)
    }
    public func receiveFromRoom(pairInput: String, options: ReceiveOptions = ReceiveOptions(), handler: (@Sendable (ReceivedParcel) async throws -> Void)? = nil) async throws -> ReceivedParcel {
        try await receiveFromRoomInternal(pairInput: pairInput, options: options, handler: handler)
    }

    public func registerMailbox() async throws -> MailboxRegisterResponse { try await registerMailboxInternal() }
    public func syncMailbox() async throws -> Bool { try await syncMailboxInternal(ensureInitialized()) }
    public func sendToPeer(targetDeviceId: String, parcel: ParcelInput, options: SendOptions = SendOptions()) async throws -> SendResult { try await sendToPeerInternal(targetDeviceId: targetDeviceId, parcel: parcel, options: options) }
    public func sendToDevice(targetDeviceId: String, parcel: ParcelInput, options: SendOptions = SendOptions()) async throws -> SendResult { try await sendToPeerInternal(targetDeviceId: targetDeviceId, parcel: parcel, options: options) }
    public func listInbox(filterAppId: String? = nil) async throws -> [InboxPreview] { try await listInboxInternal(filterAppId: filterAppId) }

    public func fetchParcel(itemId: String, options: ReceiveOptions = ReceiveOptions(), handler: @escaping @Sendable (ReceivedParcel) async throws -> Void) async throws -> Manifest {
        try await fetchParcelInternal(itemId: itemId, options: options, handler: handler).manifest
    }
    public func fetchParcel(itemId: String, appId: String? = nil, autoAck: Bool = false, onProgress: (@Sendable (TransferEvent) -> Void)? = nil) async throws -> ReceivedParcel {
        try await fetchParcelInternal(itemId: itemId, options: ReceiveOptions(onProgress: onProgress, appId: appId, autoAck: autoAck), handler: nil)
    }
    public func ackItem(itemId: String) async throws { try await ackItemInternal(st: ensureInitialized(), itemId: itemId) }
    public func ackItem(_ itemId: String) async throws { try await ackItemInternal(st: ensureInitialized(), itemId: itemId) }

    public func watchInbox(initialSinceTs: Int64? = nil, onEvent: @escaping @Sendable (InboxWatchEvent) async throws -> Void) async throws {
        try await watchInboxInternal(initialSinceTs: initialSinceTs, onEvent: onEvent)
    }
    public nonisolated func watchInbox(initialSinceTs: Int64? = nil) -> AsyncThrowingStream<InboxWatchEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    try await self.watchInbox(initialSinceTs: initialSinceTs) { continuation.yield($0) }
                    continuation.finish()
                } catch is CancellationError { continuation.finish() }
                catch let se as SyncError where se.code == .errCancelled { continuation.finish() }
                catch { continuation.finish(throwing: error) }
            }
            continuation.onTermination = { @Sendable _ in task.cancel() }
        }
    }

    public func revokeDevice(deviceId: String) async throws { try await revokeDeviceInternal(deviceId: deviceId) }
    public func revokeDevice(_ deviceId: String) async throws { try await revokeDeviceInternal(deviceId: deviceId) }

    public func close() {
        guard !isClosed else { return }
        isClosed = true; initTask?.cancel(); initTask = nil; initializedState = nil; pendingAckItems.removeAll()
        transport.close()
        tempDirTracker.cleanupAll()
    }
}
