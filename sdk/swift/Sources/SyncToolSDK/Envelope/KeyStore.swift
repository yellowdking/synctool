import Darwin
import Foundation
import Security

// MARK: - SyncKeyStore Protocol & Memory / File / Keychain Actors (`ENVELOPE_AND_SDK.md` §5.1)

public protocol SyncKeyStore: Sendable {
    func loadOrCreateMasterSeed() async throws -> Data
    func getLocalLabel() async throws -> String?
    func setLocalLabel(_ label: String) async throws
    func getRelayProfile(_ relayIdOrAlias: String) async throws -> RelayProfile?
    func getDefaultRelayProfile() async throws -> RelayProfile?
    func listRelayProfiles() async throws -> [RelayProfile]
    func saveRelayProfile(_ profile: RelayProfile) async throws
    func listDevices() async throws -> [DeviceCard]
    func listAllDevices() async throws -> [DeviceCard]
    func getDevice(_ deviceId: String) async throws -> DeviceCard?
    func putDevice(_ card: DeviceCard) async throws
    func deleteDevice(_ deviceId: String) async throws
    func addPendingTokenDelete(_ tokenId: String) async throws
    func listPendingTokenDeletes() async throws -> [String]
    func removePendingTokenDelete(_ tokenId: String) async throws
    func hasSeenMsgId(_ msgId: String) async throws -> Bool
    func markSeenMsgId(_ msgId: String, createdAt: Int64, seenAt: Int64) async throws
    func getReplayWatermark() async throws -> Int64
    func getCachedManifest(_ itemId: String) async throws -> CachedManifestEntry?
    func putCachedManifest(_ entry: CachedManifestEntry) async throws
    func deleteCachedManifest(_ itemId: String) async throws
    func pruneCachedManifests(_ activeItemIds: Set<String>) async throws
    func getCheckpoint(direction: String, msgId: String, partId: Int) async throws -> TransferCheckpoint?
    func putCheckpoint(_ cp: TransferCheckpoint) async throws
    func deleteCheckpoint(direction: String, msgId: String, partId: Int) async throws
}

public typealias KeyStore = SyncKeyStore

public actor MemoryKeyStore: SyncKeyStore {
    private var masterSeed: Data?, localMetaKey: Data?
    private var st = PersistedKeyStoreState()

    public init(initialSeed: Data? = nil) {
        if let seed = initialSeed, seed.count == SyncCrypto.masterSeedSize {
            self.masterSeed = Data(seed); self.localMetaKey = (try? DeviceKeys.fromMasterSeed(seed))?.localMetaKey
        }
    }
    private func loadSeed() throws -> Data {
        if let s = masterSeed { return s }
        let gen = try SyncCrypto.generateMasterSeed()
        masterSeed = gen; localMetaKey = try DeviceKeys.fromMasterSeed(gen).localMetaKey
        return gen
    }
    private func mk() throws -> Data { if let k = localMetaKey { return k }; return try DeviceKeys.fromMasterSeed(loadSeed()).localMetaKey }

    public func loadOrCreateMasterSeed() async throws -> Data { try loadSeed() }
    public func getLocalLabel() async throws -> String? { st.localLabel }
    public func setLocalLabel(_ label: String) async throws { st.localLabel = label.trimmingCharacters(in: .whitespacesAndNewlines) }
    public func getRelayProfile(_ idOrAlias: String) async throws -> RelayProfile? { st.relay(idOrAlias) }
    public func getDefaultRelayProfile() async throws -> RelayProfile? { st.defaultRelay() }
    public func listRelayProfiles() async throws -> [RelayProfile] { st.sortedRelays() }
    public func saveRelayProfile(_ profile: RelayProfile) async throws { st.saveRelay(profile) }
    public func listDevices() async throws -> [DeviceCard] { st.activeDevices() }
    public func listAllDevices() async throws -> [DeviceCard] { st.allDevices() }
    public func getDevice(_ deviceId: String) async throws -> DeviceCard? { st.device(deviceId) }
    public func putDevice(_ card: DeviceCard) async throws { st.upsertDevice(card) }
    public func deleteDevice(_ deviceId: String) async throws { st.devices.removeValue(forKey: deviceId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) }
    public func addPendingTokenDelete(_ tokenId: String) async throws { _ = st.addPendingTok(tokenId) }
    public func listPendingTokenDeletes() async throws -> [String] { st.pendingTokenDeletes }
    public func removePendingTokenDelete(_ tokenId: String) async throws { st.pendingTokenDeletes.removeAll { $0 == tokenId.trimmingCharacters(in: .whitespacesAndNewlines) } }
    public func hasSeenMsgId(_ msgId: String) async throws -> Bool { st.hasSeen(msgId) }
    public func markSeenMsgId(_ msgId: String, createdAt: Int64, seenAt: Int64) async throws { st.markSeen(msgId, createdAt: createdAt, seenAt: seenAt) }
    public func getReplayWatermark() async throws -> Int64 { st.replayWatermarkTs }
    public func getCachedManifest(_ itemId: String) async throws -> CachedManifestEntry? { try st.openManifest(itemId, mk: mk()) }
    public func putCachedManifest(_ entry: CachedManifestEntry) async throws { st.sealedManifestCache[entry.itemId] = try LocalMetaCacheCodec.sealCachedManifest(localMetaKey32: mk(), entry: entry) }
    public func deleteCachedManifest(_ itemId: String) async throws { st.sealedManifestCache.removeValue(forKey: itemId) }
    public func pruneCachedManifests(_ activeItemIds: Set<String>) async throws { _ = st.pruneManifests(activeItemIds) }
    public func getCheckpoint(direction: String, msgId: String, partId: Int) async throws -> TransferCheckpoint? { try st.openCheckpoint(direction: direction, msgId: msgId, partId: partId, mk: mk()) }
    public func putCheckpoint(_ cp: TransferCheckpoint) async throws {
        let keyMat = try mk()
        st.pruneExpiredCheckpointsIfNeeded(mk: keyMat)
        let k = TransferCheckpoint.buildKey(direction: cp.direction, msgId: cp.msgId, partId: cp.partId)
        st.sealedCheckpoints[k] = try LocalMetaCacheCodec.sealCheckpoint(localMetaKey32: keyMat, cp: cp)
    }
    public func deleteCheckpoint(direction: String, msgId: String, partId: Int) async throws {
        st.sealedCheckpoints.removeValue(forKey: TransferCheckpoint.buildKey(direction: direction, msgId: msgId, partId: partId))
    }
}

public actor FileKeyStore: SyncKeyStore {
    private let fileURL: URL
    private var st: PersistedKeyStoreState

    public init(directoryURL: URL) throws {
        var dirStat = Darwin.stat()
        if directoryURL.path.withCString({ Darwin.lstat($0, &dirStat) }) == 0 {
            guard (dirStat.st_mode & S_IFMT) == S_IFDIR else {
                throw SyncError(code: .errKeystoreError, message: "keystore dir must be a real directory, not a symlink")
            }
        } else if (try? FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)) == nil {
            throw SyncError(code: .errKeystoreError, message: "create keystore dir failed")
        }
        _ = directoryURL.path.withCString { Darwin.chmod($0, mode_t(0o700)) }
        self.fileURL = directoryURL.appendingPathComponent("keystore.json", isDirectory: false)
        if FileManager.default.fileExists(atPath: fileURL.path) {
            guard let data = try? Data(contentsOf: fileURL), let decoded = try? JSONDecoder().decode(PersistedKeyStoreState.self, from: data) else {
                throw SyncError(code: .errKeystoreError, message: "corrupted keystore.json")
            }
            self.st = decoded
        } else { self.st = PersistedKeyStoreState() }
    }

    private func persist() throws { try writeRestrictedFileAtomically(JSONEncoder().encode(st), to: fileURL) }
    private func ensureSeed() throws -> Data {
        if let b64 = st.masterSeedB64u, !b64.isEmpty {
            guard let raw = try? SyncCrypto.b64uDecode(b64), raw.count == 32 else {
                throw SyncError(code: .errKeystoreError, message: "corrupted master seed in keystore.json")
            }
            return raw
        }
        let gen = try SyncCrypto.generateMasterSeed()
        st.masterSeedB64u = SyncCrypto.b64uEncode(gen); try persist()
        return gen
    }
    private func mk() throws -> Data { try DeviceKeys.fromMasterSeed(ensureSeed()).localMetaKey }

    public func loadOrCreateMasterSeed() async throws -> Data { try ensureSeed() }
    public func getLocalLabel() async throws -> String? { st.localLabel }
    public func setLocalLabel(_ label: String) async throws { st.localLabel = label.trimmingCharacters(in: .whitespacesAndNewlines); try persist() }
    public func getRelayProfile(_ idOrAlias: String) async throws -> RelayProfile? { st.relay(idOrAlias) }
    public func getDefaultRelayProfile() async throws -> RelayProfile? { st.defaultRelay() }
    public func listRelayProfiles() async throws -> [RelayProfile] { st.sortedRelays() }
    public func saveRelayProfile(_ profile: RelayProfile) async throws { st.saveRelay(profile); try persist() }
    public func listDevices() async throws -> [DeviceCard] { st.activeDevices() }
    public func listAllDevices() async throws -> [DeviceCard] { st.allDevices() }
    public func getDevice(_ deviceId: String) async throws -> DeviceCard? { st.device(deviceId) }
    public func putDevice(_ card: DeviceCard) async throws { st.upsertDevice(card); try persist() }
    public func deleteDevice(_ deviceId: String) async throws { st.devices.removeValue(forKey: deviceId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()); try persist() }
    public func addPendingTokenDelete(_ tokenId: String) async throws { if st.addPendingTok(tokenId) { try persist() } }
    public func listPendingTokenDeletes() async throws -> [String] { st.pendingTokenDeletes }
    public func removePendingTokenDelete(_ tokenId: String) async throws { st.pendingTokenDeletes.removeAll { $0 == tokenId.trimmingCharacters(in: .whitespacesAndNewlines) }; try persist() }
    public func hasSeenMsgId(_ msgId: String) async throws -> Bool { st.hasSeen(msgId) }
    public func markSeenMsgId(_ msgId: String, createdAt: Int64, seenAt: Int64) async throws { st.markSeen(msgId, createdAt: createdAt, seenAt: seenAt); try persist() }
    public func getReplayWatermark() async throws -> Int64 { st.replayWatermarkTs }
    public func getCachedManifest(_ itemId: String) async throws -> CachedManifestEntry? { try st.openManifest(itemId, mk: mk()) }
    public func putCachedManifest(_ entry: CachedManifestEntry) async throws { st.sealedManifestCache[entry.itemId] = try LocalMetaCacheCodec.sealCachedManifest(localMetaKey32: mk(), entry: entry); try persist() }
    public func deleteCachedManifest(_ itemId: String) async throws { st.sealedManifestCache.removeValue(forKey: itemId); try persist() }
    public func pruneCachedManifests(_ activeItemIds: Set<String>) async throws { if st.pruneManifests(activeItemIds) { try persist() } }
    public func getCheckpoint(direction: String, msgId: String, partId: Int) async throws -> TransferCheckpoint? { try st.openCheckpoint(direction: direction, msgId: msgId, partId: partId, mk: mk()) }
    public func putCheckpoint(_ cp: TransferCheckpoint) async throws {
        let keyMat = try mk()
        st.pruneExpiredCheckpointsIfNeeded(mk: keyMat)
        let k = TransferCheckpoint.buildKey(direction: cp.direction, msgId: cp.msgId, partId: cp.partId)
        st.sealedCheckpoints[k] = try LocalMetaCacheCodec.sealCheckpoint(localMetaKey32: keyMat, cp: cp); try persist()
    }
    public func deleteCheckpoint(direction: String, msgId: String, partId: Int) async throws {
        st.sealedCheckpoints.removeValue(forKey: TransferCheckpoint.buildKey(direction: direction, msgId: msgId, partId: partId)); try persist()
    }
}

/// Hardware-backed Keychain `SyncKeyStore` storing ONLY 32B `device_master_seed` in Apple Keychain
/// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) and sealing the local state file with `LocalMetaKey`.
public actor KeychainKeyStore: SyncKeyStore {
    private let service: String, account: String, stateFileURL: URL
    private var cachedSeed: Data?, loaded = false
    private var st = PersistedKeyStoreState()

    public init(service: String = "com.yellowdking.synctool", account: String = "device_master_seed", stateFileURL: URL) {
        self.service = service; self.account = account; self.stateFileURL = stateFileURL
    }

    private func ensureLoaded() throws -> (Data, Data) {
        let seed: Data
        if let s = cachedSeed {
            seed = s
        } else {
            let s = try keychainLoadOrCreateSeed()
            cachedSeed = s
            seed = s
        }
        let mk = try DeviceKeys.fromMasterSeed(seed).localMetaKey
        if !loaded {
            if FileManager.default.fileExists(atPath: stateFileURL.path) {
                let pt = try StreamCipher.openLocalMeta(localMetaKey32: mk, context: "synctool-v1/keychain-state-v1", blob: Data(contentsOf: stateFileURL))
                st = try JSONDecoder().decode(PersistedKeyStoreState.self, from: pt)
            }
            loaded = true
        }
        return (seed, mk)
    }

    private func persist(_ mk: Data) throws {
        st.masterSeedB64u = nil
        let sealed = try StreamCipher.sealLocalMeta(localMetaKey32: mk, context: "synctool-v1/keychain-state-v1", plaintext: JSONEncoder().encode(st))
        let parentDir = stateFileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        _ = parentDir.path.withCString { Darwin.chmod($0, mode_t(0o700)) }
        try writeRestrictedFileAtomically(sealed, to: stateFileURL)
    }

    private func keychainLoadOrCreateSeed() throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecAttrAccount as String: account, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data, data.count == 32 { return data }
        guard status == errSecItemNotFound else { throw SyncError(code: .errKeystoreError, message: "Keychain read failed (\(status))") }
        let gen = try SyncCrypto.generateMasterSeed()
        let addAttrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecValueData as String: gen, kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let addStatus = SecItemAdd(addAttrs as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            var retry: CFTypeRef?
            if SecItemCopyMatching(query as CFDictionary, &retry) == errSecSuccess, let d = retry as? Data, d.count == 32 { return d }
        }
        guard addStatus == errSecSuccess else { throw SyncError(code: .errKeystoreError, message: "Keychain write failed (\(addStatus))") }
        return gen
    }

    public func loadOrCreateMasterSeed() async throws -> Data { try ensureLoaded().0 }
    public func getLocalLabel() async throws -> String? { _ = try ensureLoaded(); return st.localLabel }
    public func setLocalLabel(_ label: String) async throws { let (_, mk) = try ensureLoaded(); st.localLabel = label.trimmingCharacters(in: .whitespacesAndNewlines); try persist(mk) }
    public func getRelayProfile(_ idOrAlias: String) async throws -> RelayProfile? { _ = try ensureLoaded(); return st.relay(idOrAlias) }
    public func getDefaultRelayProfile() async throws -> RelayProfile? { _ = try ensureLoaded(); return st.defaultRelay() }
    public func listRelayProfiles() async throws -> [RelayProfile] { _ = try ensureLoaded(); return st.sortedRelays() }
    public func saveRelayProfile(_ profile: RelayProfile) async throws { let (_, mk) = try ensureLoaded(); st.saveRelay(profile); try persist(mk) }
    public func listDevices() async throws -> [DeviceCard] { _ = try ensureLoaded(); return st.activeDevices() }
    public func listAllDevices() async throws -> [DeviceCard] { _ = try ensureLoaded(); return st.allDevices() }
    public func getDevice(_ deviceId: String) async throws -> DeviceCard? { _ = try ensureLoaded(); return st.device(deviceId) }
    public func putDevice(_ card: DeviceCard) async throws { let (_, mk) = try ensureLoaded(); st.upsertDevice(card); try persist(mk) }
    public func deleteDevice(_ deviceId: String) async throws { let (_, mk) = try ensureLoaded(); st.devices.removeValue(forKey: deviceId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()); try persist(mk) }
    public func addPendingTokenDelete(_ tokenId: String) async throws { let (_, mk) = try ensureLoaded(); if st.addPendingTok(tokenId) { try persist(mk) } }
    public func listPendingTokenDeletes() async throws -> [String] { _ = try ensureLoaded(); return st.pendingTokenDeletes }
    public func removePendingTokenDelete(_ tokenId: String) async throws { let (_, mk) = try ensureLoaded(); st.pendingTokenDeletes.removeAll { $0 == tokenId.trimmingCharacters(in: .whitespacesAndNewlines) }; try persist(mk) }
    public func hasSeenMsgId(_ msgId: String) async throws -> Bool { _ = try ensureLoaded(); return st.hasSeen(msgId) }
    public func markSeenMsgId(_ msgId: String, createdAt: Int64, seenAt: Int64) async throws { let (_, mk) = try ensureLoaded(); st.markSeen(msgId, createdAt: createdAt, seenAt: seenAt); try persist(mk) }
    public func getReplayWatermark() async throws -> Int64 { _ = try ensureLoaded(); return st.replayWatermarkTs }
    public func getCachedManifest(_ itemId: String) async throws -> CachedManifestEntry? { let (_, mk) = try ensureLoaded(); return st.openManifest(itemId, mk: mk) }
    public func putCachedManifest(_ entry: CachedManifestEntry) async throws { let (_, mk) = try ensureLoaded(); st.sealedManifestCache[entry.itemId] = try LocalMetaCacheCodec.sealCachedManifest(localMetaKey32: mk, entry: entry); try persist(mk) }
    public func deleteCachedManifest(_ itemId: String) async throws { let (_, mk) = try ensureLoaded(); st.sealedManifestCache.removeValue(forKey: itemId); try persist(mk) }
    public func pruneCachedManifests(_ activeItemIds: Set<String>) async throws { let (_, mk) = try ensureLoaded(); if st.pruneManifests(activeItemIds) { try persist(mk) } }
    public func getCheckpoint(direction: String, msgId: String, partId: Int) async throws -> TransferCheckpoint? { let (_, mk) = try ensureLoaded(); return st.openCheckpoint(direction: direction, msgId: msgId, partId: partId, mk: mk) }
    public func putCheckpoint(_ cp: TransferCheckpoint) async throws {
        let (_, mk) = try ensureLoaded()
        st.pruneExpiredCheckpointsIfNeeded(mk: mk)
        let k = TransferCheckpoint.buildKey(direction: cp.direction, msgId: cp.msgId, partId: cp.partId)
        st.sealedCheckpoints[k] = try LocalMetaCacheCodec.sealCheckpoint(localMetaKey32: mk, cp: cp); try persist(mk)
    }
    public func deleteCheckpoint(direction: String, msgId: String, partId: Int) async throws {
        let (_, mk) = try ensureLoaded(); st.sealedCheckpoints.removeValue(forKey: TransferCheckpoint.buildKey(direction: direction, msgId: msgId, partId: partId)); try persist(mk)
    }
}

private func writeRestrictedFileAtomically(_ data: Data, to fileURL: URL) throws {
    do {
        #if os(iOS)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: fileURL, options: [.atomic])
        _ = fileURL.path.withCString { Darwin.chmod($0, mode_t(0o600)) }
        #endif
    } catch {
        throw SyncError(code: .errKeystoreError, message: "persist keystore state failed")
    }
}
