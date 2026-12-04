import Foundation

public let defaultSeenMsgRetentionDays: Int64 = 30
public let defaultSeenMsgMinEntries: Int = 4096
public let defaultSeenMsgMaxEntries: Int = 65536

public struct DeviceCard: Codable, Sendable, Equatable, CustomStringConvertible {
    public var deviceId: String, label: String, platform: String, signPk: String, kemPk: String
    public var issuedAt: Int64, cardSig: String, relayOrigin: String, relayId: String, mailboxId: String
    public var outboundDepositToken: String, inboundTokenId: String, inboundTokenHash: String
    public var pairedAt: Int64, revoked: Bool, pendingTokenDelete: Bool
    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id", label, platform, signPk = "sign_pk", kemPk = "kem_pk"
        case issuedAt = "issued_at", cardSig = "card_sig", relayOrigin = "relay_origin", relayId = "relay_id"
        case mailboxId = "mailbox_id", outboundDepositToken = "outbound_deposit_token"
        case inboundTokenId = "inbound_token_id", inboundTokenHash = "inbound_token_hash"
        case pairedAt = "paired_at", revoked, pendingTokenDelete = "pending_token_delete"
    }

    public init(
        deviceId: String, label: String, platform: String = "", signPk: String, kemPk: String, issuedAt: Int64,
        cardSig: String, relayOrigin: String = "", relayId: String = "", mailboxId: String = "",
        outboundDepositToken: String = "", inboundTokenId: String = "", inboundTokenHash: String = "",
        pairedAt: Int64 = 0, revoked: Bool = false, pendingTokenDelete: Bool = false
    ) {
        self.deviceId = deviceId; self.label = label; self.platform = platform; self.signPk = signPk; self.kemPk = kemPk
        self.issuedAt = issuedAt; self.cardSig = cardSig; self.relayOrigin = relayOrigin; self.relayId = relayId
        self.mailboxId = mailboxId; self.outboundDepositToken = outboundDepositToken; self.inboundTokenId = inboundTokenId
        self.inboundTokenHash = inboundTokenHash; self.pairedAt = pairedAt; self.revoked = revoked; self.pendingTokenDelete = pendingTokenDelete
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        deviceId = try c.decode(String.self, forKey: .deviceId)
        label = try c.decode(String.self, forKey: .label)
        platform = try c.decodeIfPresent(String.self, forKey: .platform) ?? ""
        signPk = try c.decode(String.self, forKey: .signPk)
        kemPk = try c.decode(String.self, forKey: .kemPk)
        issuedAt = try c.decode(Int64.self, forKey: .issuedAt)
        cardSig = try c.decode(String.self, forKey: .cardSig)
        relayOrigin = try c.decodeIfPresent(String.self, forKey: .relayOrigin) ?? ""
        relayId = try c.decodeIfPresent(String.self, forKey: .relayId) ?? ""
        mailboxId = try c.decodeIfPresent(String.self, forKey: .mailboxId) ?? ""
        outboundDepositToken = try c.decodeIfPresent(String.self, forKey: .outboundDepositToken) ?? ""
        inboundTokenId = try c.decodeIfPresent(String.self, forKey: .inboundTokenId) ?? ""
        inboundTokenHash = try c.decodeIfPresent(String.self, forKey: .inboundTokenHash) ?? ""
        pairedAt = try c.decodeIfPresent(Int64.self, forKey: .pairedAt) ?? 0
        revoked = try c.decodeIfPresent(Bool.self, forKey: .revoked) ?? false
        pendingTokenDelete = try c.decodeIfPresent(Bool.self, forKey: .pendingTokenDelete) ?? false
    }

    public var description: String {
        "DeviceCard(deviceId=\(deviceId), label=\(label), platform=\(platform), relayId=\(relayId), mailboxId=\(mailboxId), revoked=\(revoked), pendingTokenDelete=\(pendingTokenDelete), outboundDepositToken=[REDACTED])"
    }
}

public struct SeenMsgEntry: Codable, Sendable, Equatable {
    public var msgId: String, createdAt: Int64, seenAt: Int64
    enum CodingKeys: String, CodingKey { case msgId = "msg_id", createdAt = "created_at", seenAt = "seen_at" }
    public init(msgId: String, createdAt: Int64, seenAt: Int64) {
        self.msgId = msgId; self.createdAt = createdAt; self.seenAt = seenAt
    }
}

public struct CachedManifestEntry: Codable, Sendable, Equatable {
    public var itemId: String, cachedAt: Int64, expiresAt: Int64, manifestSha256: String, manifest: Manifest
    enum CodingKeys: String, CodingKey {
        case itemId = "item_id", cachedAt = "cached_at", expiresAt = "expires_at", manifestSha256 = "manifest_sha256", manifest
    }
    public init(itemId: String, cachedAt: Int64, expiresAt: Int64, manifestSha256: String = "", manifest: Manifest) {
        self.itemId = itemId; self.cachedAt = cachedAt; self.expiresAt = expiresAt; self.manifestSha256 = manifestSha256; self.manifest = manifest
    }
}

public struct TransferCheckpoint: Codable, Sendable, Equatable {
    public var key: String, direction: String, msgId: String, itemId: String
    public var partId: Int, nextTxIdx: Int, nextBlockIdx: Int64, uploadToken: String, expiresAt: Int64
    enum CodingKeys: String, CodingKey {
        case key, direction, msgId = "msg_id", itemId = "item_id", partId = "part_id"
        case nextTxIdx = "next_tx_idx", nextBlockIdx = "next_block_idx", uploadToken = "upload_token", expiresAt = "expires_at"
    }
    public init(
        key: String = "", direction: String, msgId: String, itemId: String = "", partId: Int,
        nextTxIdx: Int, nextBlockIdx: Int64, uploadToken: String = "", expiresAt: Int64 = 0
    ) {
        self.key = key.isEmpty ? Self.buildKey(direction: direction, msgId: msgId, partId: partId) : key
        self.direction = direction; self.msgId = msgId; self.itemId = itemId; self.partId = partId
        self.nextTxIdx = nextTxIdx; self.nextBlockIdx = nextBlockIdx; self.uploadToken = uploadToken; self.expiresAt = expiresAt
    }
    public static func buildKey(direction: String, msgId: String, partId: Int) -> String { "\(direction):\(msgId.lowercased()):\(partId)" }
}

public enum LocalMetaCacheCodec {
    public static func sealCachedManifest(localMetaKey32: Data, entry: CachedManifestEntry) throws -> String {
        let raw = try JSONEncoder().encode(entry)
        return SyncCrypto.b64uEncode(try StreamCipher.sealLocalMeta(localMetaKey32: localMetaKey32, context: "synctool-v1/manifest-cache:\(entry.itemId)", plaintext: raw))
    }

    public static func openCachedManifest(localMetaKey32: Data, itemId: String, sealedB64u: String) -> CachedManifestEntry? {
        guard let blob = try? SyncCrypto.b64uDecode(sealedB64u),
              let raw = try? StreamCipher.openLocalMeta(localMetaKey32: localMetaKey32, context: "synctool-v1/manifest-cache:\(itemId)", blob: blob) else { return nil }
        return try? JSONDecoder().decode(CachedManifestEntry.self, from: raw)
    }

    public static func sealCheckpoint(localMetaKey32: Data, cp: TransferCheckpoint) throws -> String {
        let key = cp.key.isEmpty ? TransferCheckpoint.buildKey(direction: cp.direction, msgId: cp.msgId, partId: cp.partId) : cp.key
        var norm = cp; norm.key = key
        let raw = try JSONEncoder().encode(norm)
        return SyncCrypto.b64uEncode(try StreamCipher.sealLocalMeta(localMetaKey32: localMetaKey32, context: "synctool-v1/checkpoint:\(key)", plaintext: raw))
    }

    public static func openCheckpoint(localMetaKey32: Data, key: String, sealedB64u: String) -> TransferCheckpoint? {
        guard let blob = try? SyncCrypto.b64uDecode(sealedB64u),
              let raw = try? StreamCipher.openLocalMeta(localMetaKey32: localMetaKey32, context: "synctool-v1/checkpoint:\(key)", blob: blob) else { return nil }
        return try? JSONDecoder().decode(TransferCheckpoint.self, from: raw)
    }
}

internal struct PersistedKeyStoreState: Codable {
    var version: Int = 1
    var masterSeedB64u: String?
    var localLabel: String?
    var replayWatermarkTs: Int64 = 0
    var pendingTokenDeletes: [String] = []
    var relays: [String: RelayProfile] = [:]
    var devices: [String: DeviceCard] = [:]
    var seenMsgs: [String: SeenMsgEntry] = [:]
    var sealedManifestCache: [String: String] = [:]
    var sealedCheckpoints: [String: String] = [:]
    var minSeenAtCache: Int64? = nil

    enum CodingKeys: String, CodingKey {
        case version, masterSeedB64u, localLabel, replayWatermarkTs, pendingTokenDeletes
        case relays, devices, seenMsgs, sealedManifestCache, sealedCheckpoints
    }

    func relay(_ idOrAlias: String) -> RelayProfile? {
        relays[idOrAlias] ?? relays.values.first { !$0.alias.isEmpty && $0.alias.caseInsensitiveCompare(idOrAlias) == .orderedSame }
    }
    func defaultRelay() -> RelayProfile? { relays.values.first { $0.isDefault } ?? relays.values.min { $0.relayId < $1.relayId } }
    func sortedRelays() -> [RelayProfile] { relays.values.sorted { $0.relayId < $1.relayId } }
    func activeDevices() -> [DeviceCard] { devices.values.filter { !$0.revoked }.sorted { $0.pairedAt < $1.pairedAt } }
    func allDevices() -> [DeviceCard] { devices.values.sorted { $0.pairedAt < $1.pairedAt } }
    func device(_ id: String) -> DeviceCard? { devices[id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] }
    func hasSeen(_ id: String) -> Bool { seenMsgs[id.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] != nil }

    mutating func saveRelay(_ profile: RelayProfile) {
        var u = profile
        if u.isDefault || relays.isEmpty {
            u.isDefault = true
            for k in relays.keys where k != u.relayId { relays[k]?.isDefault = false }
        }
        relays[u.relayId] = u
    }
    mutating func upsertDevice(_ card: DeviceCard) {
        var c = card; c.deviceId = c.deviceId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(); devices[c.deviceId] = c
    }
    mutating func addPendingTok(_ tokenId: String) -> Bool {
        let t = tokenId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty && !pendingTokenDeletes.contains(t) else { return false }
        pendingTokenDeletes.append(t); return true
    }
    mutating func markSeen(_ msgId: String, createdAt: Int64, seenAt: Int64) {
        let id = msgId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let prev = seenMsgs[id]
        seenMsgs[id] = SeenMsgEntry(msgId: id, createdAt: createdAt, seenAt: seenAt)
        if let p = prev, let curMin = minSeenAtCache, p.seenAt == curMin, seenAt > curMin {
            minSeenAtCache = nil
        } else if seenMsgs.count == 1 {
            minSeenAtCache = seenAt
        } else if let curMin = minSeenAtCache, seenAt < curMin {
            minSeenAtCache = seenAt
        }
        guard seenMsgs.count > defaultSeenMsgMinEntries else { return }

        let cutoff = Int64(Date().timeIntervalSince1970) - defaultSeenMsgRetentionDays * 86_400
        let overMax = seenMsgs.count - defaultSeenMsgMaxEntries
        if overMax <= 0 {
            if minSeenAtCache == nil {
                var m: Int64? = nil
                for e in seenMsgs.values { if m == nil || e.seenAt < m! { m = e.seenAt } }
                minSeenAtCache = m
            }
            if let m = minSeenAtCache, m >= cutoff { return }
        } else if overMax == 1, let m = minSeenAtCache, m >= cutoff {
            var victim: SeenMsgEntry? = nil
            var secondSeenAt: Int64? = nil
            for e in seenMsgs.values {
                if let v = victim {
                    let isSmaller = (e.seenAt != v.seenAt) ? (e.seenAt < v.seenAt)
                        : ((e.createdAt != v.createdAt) ? (e.createdAt < v.createdAt) : (e.msgId < v.msgId))
                    if isSmaller {
                        if secondSeenAt == nil || v.seenAt < secondSeenAt! { secondSeenAt = v.seenAt }
                        victim = e
                    } else if secondSeenAt == nil || e.seenAt < secondSeenAt! {
                        secondSeenAt = e.seenAt
                    }
                } else {
                    victim = e
                }
            }
            if let v = victim {
                seenMsgs.removeValue(forKey: v.msgId)
                if v.createdAt > replayWatermarkTs { replayWatermarkTs = v.createdAt }
            }
            minSeenAtCache = secondSeenAt
            return
        }

        let sorted = seenMsgs.values.sorted {
            if $0.seenAt != $1.seenAt { return $0.seenAt < $1.seenAt }
            if $0.createdAt != $1.createdAt { return $0.createdAt < $1.createdAt }
            return $0.msgId < $1.msgId
        }
        var nextMin: Int64? = nil
        for entry in sorted {
            let needCapEvict = seenMsgs.count > defaultSeenMsgMaxEntries
            if !needCapEvict && seenMsgs.count <= defaultSeenMsgMinEntries {
                nextMin = entry.seenAt
                break
            }
            if needCapEvict || entry.seenAt < cutoff {
                seenMsgs.removeValue(forKey: entry.msgId)
                if entry.createdAt > replayWatermarkTs { replayWatermarkTs = entry.createdAt }
            } else {
                nextMin = entry.seenAt
                break
            }
        }
        minSeenAtCache = nextMin
    }
    mutating func openManifest(_ itemId: String, mk: Data) -> CachedManifestEntry? {
        guard let sealed = sealedManifestCache[itemId] else { return nil }
        let opened = LocalMetaCacheCodec.openCachedManifest(localMetaKey32: mk, itemId: itemId, sealedB64u: sealed)
        if opened == nil { sealedManifestCache.removeValue(forKey: itemId) }
        return opened
    }
    mutating func pruneManifests(_ activeIds: Set<String>) -> Bool {
        var changed = false
        for k in Array(sealedManifestCache.keys) where !activeIds.contains(k) { sealedManifestCache.removeValue(forKey: k); changed = true }
        return changed
    }
    mutating func openCheckpoint(direction: String, msgId: String, partId: Int, mk: Data) -> TransferCheckpoint? {
        let k = TransferCheckpoint.buildKey(direction: direction, msgId: msgId, partId: partId)
        guard let sealed = sealedCheckpoints[k] else { return nil }
        let nowSec = Int64(Date().timeIntervalSince1970)
        guard let cp = LocalMetaCacheCodec.openCheckpoint(localMetaKey32: mk, key: k, sealedB64u: sealed),
              cp.expiresAt <= 0 || cp.expiresAt >= nowSec else {
            sealedCheckpoints.removeValue(forKey: k); return nil
        }
        return cp
    }
    mutating func pruneExpiredCheckpointsIfNeeded(mk: Data) {
        guard sealedCheckpoints.count > 256 else { return }
        let nowSec = Int64(Date().timeIntervalSince1970)
        for k in Array(sealedCheckpoints.keys) {
            guard let sealed = sealedCheckpoints[k],
                  let cp = LocalMetaCacheCodec.openCheckpoint(localMetaKey32: mk, key: k, sealedB64u: sealed),
                  cp.expiresAt <= 0 || cp.expiresAt >= nowSec else {
                sealedCheckpoints.removeValue(forKey: k)
                continue
            }
        }
    }
}
