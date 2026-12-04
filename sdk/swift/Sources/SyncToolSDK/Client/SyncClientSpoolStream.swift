import CryptoKit
import Darwin
import Foundation

internal struct PreparedBlob: Sendable { let partId: Int, blobKey32: Data, desc: BlobDescriptor, input: BlobInput }
internal struct PreparedParcel: Sendable {
    let msgIdRaw: Data, msgId: String, createdAt: Int64, manifest: Manifest
    let manifestUtf8: Data, manifestPad: Data, manifestSha256: Data, blobs: [PreparedBlob], parts: [PartLayout], totalEnc: Int64
}

extension SyncClient {
    internal func prepareParcel(st: InitializedState, input: ParcelInput, blocksPerChunk: Int) throws -> PreparedParcel {
        guard input.blobs.count <= ManifestCodec.maxBlobs else { throw SyncError(code: .errManifestInvalid, message: "blobs count exceeds max \(ManifestCodec.maxBlobs)") }
        let bpc = blocksPerChunk <= 0 ? 16 : blocksPerChunk, createdAt = Int64(Date().timeIntervalSince1970)
        let msgIdRaw = try SyncCrypto.randomBytes(SyncCrypto.msgIdRawSize), msgIdHex = SyncCrypto.hexEncode(msgIdRaw)
        let parcelAppId = input.appId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? appId : input.appId
        let schema = input.schema.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "generic.parcel.v1" : input.schema
        var blobs: [PreparedBlob] = [], descs: [BlobDescriptor] = []
        for (idx, bi) in input.blobs.enumerated() {
            try Task.checkCancellation()
            let partId = idx + 1, reader = try bi.openReader(); defer { reader.close() }
            var hasher = SHA256(), counted: Int64 = 0
            while true {
                let chunk = try reader.readChunk(maxBytes: 65_536)
                if chunk.isEmpty { break }
                hasher.update(data: chunk); counted += Int64(chunk.count)
            }
            let blobKey = try SyncCrypto.randomBytes(32)
            let desc = BlobDescriptor(partId: partId, role: bi.role.isEmpty ? "file" : bi.role, name: bi.name.isEmpty ? "part_\(partId).bin" : bi.name, mime: bi.mime.isEmpty ? "application/octet-stream" : bi.mime, size: counted, sha256: SyncCrypto.hexEncode(Data(hasher.finalize())), key: SyncCrypto.b64uEncode(blobKey), encoding: bi.encoding.isEmpty ? "identity" : bi.encoding, meta: bi.meta)
            blobs.append(PreparedBlob(partId: partId, blobKey32: blobKey, desc: desc, input: bi)); descs.append(desc)
        }
        let manifest = Manifest(envelopeVersion: ManifestCodec.envelopeVersion, msgId: msgIdHex, appId: parcelAppId, schema: schema, createdAt: createdAt, sender: SenderInfo(deviceId: st.deviceKeys.deviceId, label: st.deviceLabel, platform: platform), inlinePayload: input.inlinePayload, blobs: descs)
        let manifestUtf8 = try ManifestCodec.marshalManifest(manifest), manifestPad = try StreamCipher.padManifest4K(manifestUtf8)
        let p0Enc = StreamCipher.encryptedPartSize(plaintextLen: Int64(manifestPad.count))
        var parts = [PartLayout(partId: 0, totalBytes: p0Enc, chunkCount: StreamCipher.transportChunkCount(encryptedSize: p0Enc, blocksPerChunk: bpc))], totalEnc = p0Enc
        for b in blobs {
            let encSz = StreamCipher.encryptedPartSize(plaintextLen: b.desc.size)
            parts.append(PartLayout(partId: b.partId, totalBytes: encSz, chunkCount: StreamCipher.transportChunkCount(encryptedSize: encSz, blocksPerChunk: bpc))); totalEnc += encSz
        }
        return PreparedParcel(msgIdRaw: msgIdRaw, msgId: msgIdHex, createdAt: createdAt, manifest: manifest, manifestUtf8: manifestUtf8, manifestPad: manifestPad, manifestSha256: SyncCrypto.sha256(manifestUtf8), blobs: blobs, parts: parts, totalEnc: totalEnc)
    }

    internal func pullAndVerifyManifest(msgIdRaw16: Data, msgIdHex: String, p0Key32: Data, p0Np7: Data, p0Layout: PartLayout, opened: OpenedSealedHeader?, fetchChunk: (Int) async throws -> Data) async throws -> (Manifest, Data) {
        guard p0Layout.totalBytes > 0 && p0Layout.totalBytes <= Int64(ManifestCodec.maxEncryptedManifestBytes) && p0Layout.chunkCount >= 1 && p0Layout.chunkCount <= ManifestCodec.maxManifestChunks else {
            throw SyncError(code: .errManifestInvalid, message: "part_id=0 layout out of bounds")
        }
        let sc = try StreamCipher(encKey32: p0Key32, noncePrefix7: p0Np7, msgIdRaw16: msgIdRaw16, partId: 0)
        var paddedOut = Data(), blkIdx: UInt32 = 0, sawFinal = false, totalEncSeen: Int64 = 0
        for tx in 0..<p0Layout.chunkCount {
            if sawFinal { throw SyncError(code: .errStreamTruncated, message: "extra transport chunks after final manifest block") }
            let chunkBytes = try await fetchChunk(tx); totalEncSeen += Int64(chunkBytes.count)
            guard totalEncSeen <= p0Layout.totalBytes && totalEncSeen <= Int64(ManifestCodec.maxEncryptedManifestBytes) else { throw SyncError(code: .errManifestInvalid, message: "part_id=0 stream exceeded manifest byte budget") }
            let (blocksDone, fin) = try StreamCipher.decryptChunkBuffer(cipher: sc, chunkBytes: chunkBytes, startBlockIdx: blkIdx, totalBlocks: 0, isLastTransportChunk: tx == p0Layout.chunkCount - 1, alreadySawFinal: sawFinal) { paddedOut.append($0) }
            blkIdx &+= blocksDone; if fin { sawFinal = true }
        }
        guard sawFinal && totalEncSeen == p0Layout.totalBytes else { throw SyncError(code: .errStreamTruncated, message: "manifest stream missing final block or byte count mismatch") }
        let rawManifest = try StreamCipher.unpadManifest4K(paddedOut), rawSha = SyncCrypto.sha256(rawManifest)
        if let opened = opened, !SyncCrypto.constantTimeEquals(rawSha, opened.manifestSha256) { throw SyncError(code: .errCryptoSignatureInvalid, message: "manifest SHA-256 does not match signed SealedHeader") }
        let manifest = try ManifestCodec.parseManifest(rawManifest)
        guard manifest.msgId == msgIdHex else { throw SyncError(code: .errManifestInvalid, message: "manifest msg_id mismatch") }
        if let opened = opened, manifest.sender.deviceId != opened.senderDeviceId || manifest.createdAt != opened.createdAt { throw SyncError(code: .errCryptoSignatureInvalid, message: "manifest sender/created_at mismatch with SealedHeader") }
        return (manifest, rawSha)
    }

    internal func uploadAllParcelParts(mode: String, prep: PreparedParcel, p0Key: Data, p0Np: Data, blocksPerChunk: Int, onProgress: (@Sendable (TransferEvent) -> Void)?, putChunk: (Int, Int, Data) async throws -> Void) async throws {
        var totalSent: Int64 = 0; let started = DispatchTime.now().uptimeNanoseconds
        func emit(partId: Int, partDone: Int64, partTotal: Int64) {
            guard let cb = onProgress else { return }
            let elapsed = max(Double(DispatchTime.now().uptimeNanoseconds - started) / 1_000_000_000.0, 0.001)
            cb(TransferEvent(stage: "transferring", direction: "send", mode: mode, msgId: prep.msgId, partId: partId, partsTotal: prep.parts.count, bytesDone: totalSent, bytesTotal: prep.totalEnc, partBytesDone: partDone, partBytesTotal: partTotal, speedBps: Int64(Double(totalSent) / elapsed)))
        }
        var p0Done: Int64 = 0; let p0Total = prep.parts[0].totalBytes
        let p0Reader = try BlobInput.fromData(prep.manifestPad, name: "manifest").openReader(); defer { p0Reader.close() }
        try await streamUploadPart(reader: p0Reader, plaintextSize: Int64(prep.manifestPad.count), encKey32: p0Key, noncePrefix7: p0Np, msgIdRaw16: prep.msgIdRaw, partId: 0, blocksPerChunk: blocksPerChunk) { txIdx, chunk in
            try await putChunk(0, txIdx, chunk); p0Done += Int64(chunk.count); totalSent += Int64(chunk.count); emit(partId: 0, partDone: p0Done, partTotal: p0Total)
        }
        for (i, b) in prep.blobs.enumerated() {
            let (encKey, np) = try StreamCipher.deriveBlobPartKeys(msgIdRaw16: prep.msgIdRaw, partId: b.partId, blobKey32: b.blobKey32)
            let reader = try b.input.openReader(); defer { reader.close() }
            var partDone: Int64 = 0; let partTotal = prep.parts[i + 1].totalBytes
            try await streamUploadPart(reader: reader, plaintextSize: b.desc.size, encKey32: encKey, noncePrefix7: np, msgIdRaw16: prep.msgIdRaw, partId: b.partId, blocksPerChunk: blocksPerChunk) { txIdx, chunk in
                try await putChunk(b.partId, txIdx, chunk); partDone += Int64(chunk.count); totalSent += Int64(chunk.count); emit(partId: b.partId, partDone: partDone, partTotal: partTotal)
            }
        }
    }

    private func streamUploadPart(reader: BlobReader, plaintextSize: Int64, encKey32: Data, noncePrefix7: Data, msgIdRaw16: Data, partId: Int, blocksPerChunk: Int, putChunk: (Int, Data) async throws -> Void) async throws {
        let sc = try StreamCipher(encKey32: encKey32, noncePrefix7: noncePrefix7, msgIdRaw16: msgIdRaw16, partId: partId)
        let totalBlocks = StreamCipher.totalBlocks(plaintextLen: plaintextSize), bpc = max(blocksPerChunk, 1)
        var chunkOut = Data(capacity: bpc * StreamCipher.chunkCiphertextMax), blockIdx: UInt32 = 0, txIdx = 0
        while blockIdx < totalBlocks {
            try Task.checkCancellation()
            let isFinal = (blockIdx == totalBlocks - 1)
            let wantPt = isFinal ? (plaintextSize == 0 ? 0 : Int(((plaintextSize - 1) % Int64(StreamCipher.chunkPlaintextMax)) + 1)) : StreamCipher.chunkPlaintextMax
            var ptSlice = Data(capacity: wantPt)
            while ptSlice.count < wantPt {
                let piece = try reader.readChunk(maxBytes: wantPt - ptSlice.count)
                guard !piece.isEmpty else { throw SyncError(code: .errStorageIo, message: "unexpected EOF reading blob plaintext") }
                ptSlice.append(piece)
            }
            chunkOut.append(try sc.sealBlockAt(blockIdx: blockIdx, isFinal: isFinal, plaintext: ptSlice)); blockIdx &+= 1
            if (Int(blockIdx) % bpc == 0) || (blockIdx == totalBlocks) { try await putChunk(txIdx, chunkOut); chunkOut.removeAll(keepingCapacity: true); txIdx += 1 }
        }
    }

    // MARK: - Hardened Streaming Blob Pull & Checkpoint Resume (`ST-P0-2`)

    internal func pullAndVerifyBlobs(st: InitializedState, itemId: String, expiresAt: Int64, msgIdRaw16: Data, manifest: Manifest, partMap: [Int: PartLayout], totalBytes: Int64, initialDoneBytes: Int64, mode: String, onProgress: (@Sendable (TransferEvent) -> Void)?, fetchChunk: (Int, Int) async throws -> Data) async throws -> [ReceivedBlob] {
        guard partMap.count == 1 + manifest.blobs.count && partMap[0] != nil else { throw SyncError(code: .errManifestInvalid, message: "part layout count mismatch with manifest.blobs") }
        if manifest.blobs.isEmpty { return [] }
        var seenPartIds = Set<Int>()
        for blob in manifest.blobs {
            guard blob.partId > 0 && seenPartIds.insert(blob.partId).inserted, let layout = partMap[blob.partId] else { throw SyncError(code: .errManifestInvalid, message: "invalid, duplicate, or missing layout for part_id=\(blob.partId)") }
            let wantEnc = StreamCipher.encryptedPartSize(plaintextLen: blob.size), totalBlocks = StreamCipher.totalBlocks(plaintextLen: blob.size)
            guard layout.totalBytes == wantEnc && layout.chunkCount >= 1 && Int64(layout.chunkCount) <= Int64(totalBlocks) else { throw SyncError(code: .errManifestInvalid, message: "part_id=\(blob.partId) layout mismatches signed blob.size") }
        }
        try ensureSafeRealDir(st.tempDir)
        let msgDir = st.tempDir.appendingPathComponent(manifest.msgId, isDirectory: true)
        try ensureSafeRealDir(msgDir); tempDirTracker.track(msgDir)
        var doneBytes = initialDoneBytes, out: [ReceivedBlob] = []
        let started = DispatchTime.now().uptimeNanoseconds
        for blob in manifest.blobs {
            try Task.checkCancellation()
            let layout = partMap[blob.partId]!, wantEnc = StreamCipher.encryptedPartSize(plaintextLen: blob.size), totalBlocks = StreamCipher.totalBlocks(plaintextLen: blob.size)
            let partFile = msgDir.appendingPathComponent("part_\(blob.partId).part", isDirectory: false)
            let verifiedFile = msgDir.appendingPathComponent("part_\(blob.partId).verified", isDirectory: false)
            if mode == DeliveryMode.spool && verifyExistingFileSha256(verifiedFile, expectedSize: blob.size, expectedShaHex: blob.sha256) {
                doneBytes += wantEnc; out.append(ReceivedBlob(descriptor: blob, safeFileURL: verifiedFile, safeName: ManifestCodec.sanitizeFilename(blob.name))); continue
            }
            guard let rawKey = try? SyncCrypto.b64uDecode(blob.key), rawKey.count == 32 else { try? FileManager.default.removeItem(at: msgDir); tempDirTracker.untrack(msgDir); throw SyncError(code: .errManifestInvalid, message: "invalid blob key") }
            let (encKey, np) = try StreamCipher.deriveBlobPartKeys(msgIdRaw16: msgIdRaw16, partId: blob.partId, blobKey32: rawKey)
            let sc = try StreamCipher(encKey32: encKey, noncePrefix7: np, msgIdRaw16: msgIdRaw16, partId: blob.partId)
            var startTx = 0, initialBlkIdx: UInt32 = 0, resumed = false
            if mode == DeliveryMode.spool, let cp = try await keyStore.getCheckpoint(direction: "recv", msgId: manifest.msgId, partId: blob.partId),
               cp.nextTxIdx >= 1 && cp.nextTxIdx < layout.chunkCount && cp.nextBlockIdx > 0 && cp.nextBlockIdx < Int64(totalBlocks) {
                var pst = Darwin.stat()
                if partFile.path.withCString({ Darwin.lstat($0, &pst) }) == 0 && (pst.st_mode & S_IFMT) == S_IFREG && pst.st_size == cp.nextBlockIdx * Int64(StreamCipher.chunkPlaintextMax) {
                    startTx = cp.nextTxIdx; initialBlkIdx = UInt32(cp.nextBlockIdx); resumed = true
                }
            }
            var partDone = resumed ? Int64(initialBlkIdx) * Int64(StreamCipher.chunkCiphertextMax) : 0
            if resumed { doneBytes += partDone }
            let fd = partFile.path.withCString { Darwin.open($0, O_CREAT | O_WRONLY | O_NOFOLLOW | (resumed ? O_APPEND : O_TRUNC), mode_t(0o600)) }
            guard fd >= 0 else { try? FileManager.default.removeItem(at: msgDir); tempDirTracker.untrack(msgDir); throw SyncError(code: .errStorageIo, message: "open temp part file failed") }
            var fdOpen = true; defer { if fdOpen { _ = Darwin.close(fd) } }
            do {
                let dec = RollingBlockDecryptor(cipher: sc, totalBlocks: totalBlocks, initialBlockIdx: initialBlkIdx) { try writeAllFd(fd, data: $0) }
                for tx in startTx..<layout.chunkCount {
                    try dec.ensureNotFinalBeforeChunk()
                    let chunkData: Data
                    do { chunkData = try await fetchChunk(blob.partId, tx) }
                    catch is CancellationError { throw SyncError(code: .errCancelled, message: "blob download cancelled", retryable: false) }
                    catch let se as SyncError {
                        if se.code != .errCancelled && !se.isSecurityAlert && se.code != .errManifestInvalid && mode == DeliveryMode.spool && tx > 0 { throw SyncError(code: .errInterruptedResumable, message: "blob download interrupted with checkpoint saved", retryable: true) }
                        throw se
                    }
                    guard !chunkData.isEmpty else { throw SyncError(code: .errStreamTruncated, message: "empty transport chunk") }
                    guard partDone + Int64(chunkData.count) <= wantEnc else { throw SyncError(code: .errManifestInvalid, message: "part_id=\(blob.partId) ciphertext exceeded EncryptedPartSize") }
                    let base = chunkData.startIndex
                    var off = 0
                    while off < chunkData.count { let end = min(off + 32_768, chunkData.count); try dec.feed(chunkData[(base + off)..<(base + end)]); off = end }
                    try dec.finishTransportChunk()
                    partDone += Int64(chunkData.count); doneBytes += Int64(chunkData.count)
                    if mode == DeliveryMode.spool && tx + 1 < layout.chunkCount {
                        try await keyStore.putCheckpoint(TransferCheckpoint(direction: "recv", msgId: manifest.msgId, itemId: itemId, partId: blob.partId, nextTxIdx: tx + 1, nextBlockIdx: Int64(dec.blkIdx), expiresAt: expiresAt))
                    }
                    if let cb = onProgress {
                        let elapsed = max(Double(DispatchTime.now().uptimeNanoseconds - started) / 1_000_000_000.0, 0.001)
                        cb(TransferEvent(stage: "transferring", direction: "recv", mode: mode, msgId: manifest.msgId, partId: blob.partId, partsTotal: partMap.count, bytesDone: doneBytes, bytesTotal: totalBytes, partBytesDone: partDone, partBytesTotal: layout.totalBytes, speedBps: Int64(Double(doneBytes) / elapsed), resumed: resumed))
                    }
                }
                guard Darwin.fsync(fd) == 0 else { throw SyncError(code: .errStorageIo, message: "fsync temp part failed") }
                _ = Darwin.close(fd); fdOpen = false
                guard dec.sawFinal && partDone == wantEnc else { throw SyncError(code: .errStreamTruncated, message: "blob stream missing authenticated final block") }
                guard verifyExistingFileSha256(partFile, expectedSize: blob.size, expectedShaHex: blob.sha256) else { throw SyncError(code: .errHashMismatch, message: "part_id=\(blob.partId) size/sha256 mismatch") }
                try await keyStore.deleteCheckpoint(direction: "recv", msgId: manifest.msgId, partId: blob.partId)
                try? FileManager.default.removeItem(at: verifiedFile)
                guard (try? FileManager.default.moveItem(at: partFile, to: verifiedFile)) != nil else { throw SyncError(code: .errStorageIo, message: "atomic finalize verified blob failed") }
                out.append(ReceivedBlob(descriptor: blob, safeFileURL: verifiedFile, safeName: ManifestCodec.sanitizeFilename(blob.name)))
            } catch is CancellationError {
                if fdOpen { _ = Darwin.close(fd); fdOpen = false }
                if mode == DeliveryMode.pipe { try? FileManager.default.removeItem(at: msgDir); tempDirTracker.untrack(msgDir) }
                else if !resumed { try? FileManager.default.removeItem(at: partFile) }
                throw SyncError(code: .errCancelled, message: "blob download cancelled", retryable: false)
            } catch let se as SyncError {
                let keepResumeState = (mode == DeliveryMode.spool) && (se.code == .errInterruptedResumable || (se.retryable && resumed))
                if !keepResumeState {
                    if fdOpen { _ = Darwin.close(fd); fdOpen = false }
                    if mode == DeliveryMode.pipe || (!se.retryable && se.code != .errCancelled) {
                        try? FileManager.default.removeItem(at: msgDir); tempDirTracker.untrack(msgDir)
                        try? await keyStore.deleteCheckpoint(direction: "recv", msgId: manifest.msgId, partId: blob.partId)
                    } else if !resumed {
                        try? FileManager.default.removeItem(at: partFile)
                    }
                }
                throw se
            }
        }
        return out
    }
}

private func ensureSafeRealDir(_ dir: URL) throws {
    var st = Darwin.stat()
    if dir.path.withCString({ Darwin.lstat($0, &st) }) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFDIR else { throw SyncError(code: .errStorageIo, message: "temp directory must be a real directory, not a symlink") }
    } else if (try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)) == nil { throw SyncError(code: .errStorageIo, message: "create temp directory failed") }
}

private func verifyExistingFileSha256(_ url: URL, expectedSize: Int64, expectedShaHex: String) -> Bool {
    var st = Darwin.stat()
    guard url.path.withCString({ Darwin.lstat($0, &st) }) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size == expectedSize, let fh = try? FileHandle(forReadingFrom: url) else { return false }
    defer { try? fh.close() }
    var hasher = SHA256()
    while let chunk = try? fh.read(upToCount: 65_536), !chunk.isEmpty { hasher.update(data: chunk) }
    return SyncCrypto.hexEncode(Data(hasher.finalize())) == expectedShaHex
}

private func writeAllFd(_ fd: Int32, data: Data) throws {
    try data.withUnsafeBytes { rawBuf in
        guard let base = rawBuf.baseAddress else { return }
        var written = 0
        while written < rawBuf.count {
            let w = Darwin.write(fd, base.advanced(by: written), rawBuf.count - written)
            if w < 0 { if errno == EINTR { continue }; throw SyncError(code: .errStorageIo, message: "write part file failed") }
            written += w
        }
    }
}
