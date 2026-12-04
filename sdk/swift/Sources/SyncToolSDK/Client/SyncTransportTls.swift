import CryptoKit
import Foundation
import Security

/// Bounds-checked X.509 DER parser slicing raw `subjectPublicKeyInfo` TLV and `Validity` directly from `TBSCertificate`.
/// Works identically for `CA:FALSE` self-signed ECDSA P-256/P-384, RSA-2048/4096, and Ed25519 leaf certs without `trustd` self-anchor failure.
internal enum X509SpkiExtractor {
    struct TLV { let tag: UInt8; let fullRange: Range<Int>; let valRange: Range<Int>; let nextPos: Int }

    static func extractSpkiAndValidity(certDER: Data) throws -> (spkiDER: Data, notBeforeUnix: Int64, notAfterUnix: Int64) {
        let bytes = [UInt8](certDER)
        let certSeq = try readTLV(bytes, at: 0, limit: bytes.count)
        guard certSeq.tag == 0x30, certSeq.nextPos == bytes.count else {
            throw SyncError(code: .errTlsCertInvalid, message: "X.509 outer element is not a single DER SEQUENCE")
        }
        let tbs = try readTLV(bytes, at: certSeq.valRange.lowerBound, limit: certSeq.valRange.upperBound)
        guard tbs.tag == 0x30 else { throw SyncError(code: .errTlsCertInvalid, message: "X.509 TBSCertificate is not SEQUENCE") }

        var cur = tbs.valRange.lowerBound; let tbsEnd = tbs.valRange.upperBound
        let first = try readTLV(bytes, at: cur, limit: tbsEnd)
        if first.tag == 0xA0 {
            let ver = try readTLV(bytes, at: first.valRange.lowerBound, limit: first.valRange.upperBound)
            guard ver.tag == 0x02, ver.nextPos == first.valRange.upperBound else {
                throw SyncError(code: .errTlsCertInvalid, message: "X.509 invalid version field")
            }
            let serial = try readTLV(bytes, at: first.nextPos, limit: tbsEnd)
            guard serial.tag == 0x02 else { throw SyncError(code: .errTlsCertInvalid, message: "X.509 missing serialNumber") }
            cur = serial.nextPos
        } else if first.tag == 0x02 { cur = first.nextPos }
        else { throw SyncError(code: .errTlsCertInvalid, message: "X.509 invalid version/serial field") }

        let sigAlg = try readTLV(bytes, at: cur, limit: tbsEnd)
        let issuer = try readTLV(bytes, at: sigAlg.nextPos, limit: tbsEnd)
        let validity = try readTLV(bytes, at: issuer.nextPos, limit: tbsEnd)
        guard sigAlg.tag == 0x30 && issuer.tag == 0x30 && validity.tag == 0x30 else {
            throw SyncError(code: .errTlsCertInvalid, message: "X.509 invalid sigAlg/issuer/validity")
        }
        let nbTLV = try readTLV(bytes, at: validity.valRange.lowerBound, limit: validity.valRange.upperBound)
        let naTLV = try readTLV(bytes, at: nbTLV.nextPos, limit: validity.valRange.upperBound)
        guard naTLV.nextPos == validity.valRange.upperBound else {
            throw SyncError(code: .errTlsCertInvalid, message: "X.509 trailing data in Validity")
        }
        let notBefore = try parseAsn1Time(tag: nbTLV.tag, bytes: Array(bytes[nbTLV.valRange]))
        let notAfter = try parseAsn1Time(tag: naTLV.tag, bytes: Array(bytes[naTLV.valRange]))
        guard notBefore <= notAfter else {
            throw SyncError(code: .errTlsCertInvalid, message: "X.509 Validity notBefore exceeds notAfter")
        }

        let subject = try readTLV(bytes, at: validity.nextPos, limit: tbsEnd)
        let spki = try readTLV(bytes, at: subject.nextPos, limit: tbsEnd)
        guard subject.tag == 0x30 && spki.tag == 0x30 else {
            throw SyncError(code: .errTlsCertInvalid, message: "X.509 invalid subject or subjectPublicKeyInfo")
        }
        return (Data(bytes[spki.fullRange]), notBefore, notAfter)
    }

    static func readTLV(_ bytes: [UInt8], at pos: Int, limit: Int) throws -> TLV {
        guard pos >= 0 && limit <= bytes.count && limit - pos >= 2 else {
            throw SyncError(code: .errTlsCertInvalid, message: "truncated ASN.1 DER header")
        }
        let tag = bytes[pos], b1 = bytes[pos + 1]
        guard (tag & 0x1F) != 0x1F else {
            throw SyncError(code: .errTlsCertInvalid, message: "unsupported ASN.1 high-tag form")
        }
        var valStart = pos + 2, length = 0
        if (b1 & 0x80) == 0 {
            length = Int(b1)
        } else {
            let nBytes = Int(b1 & 0x7F)
            guard (1...4).contains(nBytes), nBytes <= limit - valStart, bytes[valStart] != 0 else {
                throw SyncError(code: .errTlsCertInvalid, message: "invalid ASN.1 DER length")
            }
            for i in 0..<nBytes { length = (length << 8) | Int(bytes[valStart + i]) }
            guard length >= 128 else { throw SyncError(code: .errTlsCertInvalid, message: "non-minimal ASN.1 DER length") }
            valStart += nBytes
        }
        guard length >= 0 && length <= limit - valStart else {
            throw SyncError(code: .errTlsCertInvalid, message: "ASN.1 DER value exceeds parent bounds")
        }
        let end = valStart + length
        return TLV(tag: tag, fullRange: pos..<end, valRange: valStart..<end, nextPos: end)
    }

    static func parseAsn1Time(tag: UInt8, bytes: [UInt8]) throws -> Int64 {
        guard (tag == 0x17 || tag == 0x18), bytes.last == 0x5A else {
            throw SyncError(code: .errTlsCertInvalid, message: "unsupported ASN.1 Time encoding")
        }
        var core = Array(bytes.dropLast())
        if tag == 0x18, let dotIdx = core.firstIndex(of: 0x2E) {
            let frac = core[(dotIdx + 1)...]
            guard !frac.isEmpty, frac.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else {
                throw SyncError(code: .errTlsCertInvalid, message: "invalid ASN.1 GeneralizedTime fractional seconds")
            }
            core = Array(core[..<dotIdx])
        }
        func dec(_ off: Int, _ len: Int) throws -> Int {
            guard off + len <= core.count else { throw SyncError(code: .errTlsCertInvalid, message: "short ASN.1 Time") }
            var v = 0
            for i in off..<(off + len) {
                guard core[i] >= 0x30 && core[i] <= 0x39 else { throw SyncError(code: .errTlsCertInvalid, message: "non-digit in ASN.1 Time") }
                v = v * 10 + Int(core[i] - 0x30)
            }
            return v
        }
        let year: Int, off: Int
        if tag == 0x17 {
            guard core.count == 12 else { throw SyncError(code: .errTlsCertInvalid, message: "invalid UTCTime length") }
            let yy = try dec(0, 2); year = (yy >= 50) ? (1900 + yy) : (2000 + yy); off = 2
        } else {
            guard core.count == 14 else { throw SyncError(code: .errTlsCertInvalid, message: "invalid GeneralizedTime length") }
            year = try dec(0, 4); off = 4
        }
        let month = try dec(off, 2), day = try dec(off + 2, 2), hour = try dec(off + 4, 2), minute = try dec(off + 6, 2), second = try dec(off + 8, 2)
        let isLeap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
        let maxDay: Int
        switch month {
        case 1, 3, 5, 7, 8, 10, 12: maxDay = 31
        case 4, 6, 9, 11: maxDay = 30
        case 2: maxDay = isLeap ? 29 : 28
        default: maxDay = 0
        }
        guard (1...12).contains(month), (1...maxDay).contains(day), (0...23).contains(hour), (0...59).contains(minute), (0...60).contains(second) else {
            throw SyncError(code: .errTlsCertInvalid, message: "ASN.1 Time calendar field out of range")
        }
        let y = Int64(year) - (month <= 2 ? 1 : 0), era = (y >= 0 ? y : y - 399) / 400, yoe = y - era * 400
        let m = Int64(month), doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + Int64(day) - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return (era * 146097 + doe - 719468) * 86_400 + Int64(hour) * 3_600 + Int64(minute) * 60 + Int64(second)
    }
}

/// Session-level TLS 1.3 pin/CA evaluator & `3xx` redirect blocker with bounded per-task error map.
internal final class SyncSessionDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private static let maxTrackedErrors = 256
    let scheme: String, tlsMode: String, expectedPins: [(hex: String, digest: Data)]
    private let lock = NSLock()
    private var tlsErrors: [Int: SyncError] = [:]
    private var tlsErrorOrder: [Int] = []

    init(scheme: String, tlsMode: String, expectedPins: [(hex: String, digest: Data)]) {
        self.scheme = scheme; self.tlsMode = tlsMode; self.expectedPins = expectedPins
    }

    func recordTaskError(_ taskId: Int, _ err: SyncError) {
        lock.lock()
        if tlsErrors[taskId] == nil {
            if tlsErrorOrder.count >= Self.maxTrackedErrors {
                let evictId = tlsErrorOrder.removeFirst()
                tlsErrors.removeValue(forKey: evictId)
            }
            tlsErrorOrder.append(taskId)
        }
        tlsErrors[taskId] = err
        lock.unlock()
    }

    func takeTaskError(_ taskId: Int) -> SyncError? {
        lock.lock()
        defer { lock.unlock() }
        if let idx = tlsErrorOrder.firstIndex(of: taskId) { tlsErrorOrder.remove(at: idx) }
        return tlsErrors.removeValue(forKey: taskId)
    }

    func evaluateServerTrust(_ serverTrust: SecTrust) -> Result<URLCredential, SyncError> {
        if tlsMode == TlsMode.spkiPin {
            guard let chain = SecTrustCopyCertificateChain(serverTrust),
                  CFArrayGetCount(chain) > 0,
                  let rawLeaf = CFArrayGetValueAtIndex(chain, 0) else {
                return .failure(SyncError(code: .errTlsCertInvalid, message: "relay presented no TLS leaf certificate"))
            }
            let leaf = Unmanaged<SecCertificate>.fromOpaque(rawLeaf).takeUnretainedValue()
            guard CFGetTypeID(leaf) == SecCertificateGetTypeID() else {
                return .failure(SyncError(code: .errTlsCertInvalid, message: "invalid leaf certificate CFType"))
            }
            let parsed: (spkiDER: Data, notBeforeUnix: Int64, notAfterUnix: Int64)
            do { parsed = try X509SpkiExtractor.extractSpkiAndValidity(certDER: SecCertificateCopyData(leaf) as Data) }
            catch let se as SyncError { return .failure(se) }
            catch { return .failure(SyncError(code: .errTlsCertInvalid, message: "failed to parse relay X.509 DER")) }

            let nowUnix = Int64(Date().timeIntervalSince1970)
            guard nowUnix >= parsed.notBeforeUnix && nowUnix <= parsed.notAfterUnix else {
                return .failure(SyncError(code: .errTlsCertInvalid, message: "relay certificate expired or not yet valid"))
            }
            let gotDigest = SyncCrypto.sha256(parsed.spkiDER)
            var matched = false
            for (_, wantDigest) in expectedPins where SyncCrypto.constantTimeEquals(gotDigest, wantDigest) { matched = true }
            guard matched else {
                return .failure(SyncError(
                    code: .errTlsPinMismatch, message: "relay leaf SPKI SHA-256 pin mismatch", retryable: false,
                    details: ["expected_pin": expectedPins.first?.hex ?? "", "got_pin": SyncCrypto.hexEncode(gotDigest)]
                ))
            }
            return .success(URLCredential(trust: serverTrust))
        }
        var cfErr: CFError?
        guard SecTrustEvaluateWithError(serverTrust, &cfErr) else {
            return .failure(SyncError(code: .errTlsCertInvalid, message: "system CA certificate evaluation failed"))
        }
        return .success(URLCredential(trust: serverTrust))
    }

    func handleChallenge(task: URLSessionTask, challenge: URLAuthenticationChallenge, onError: ((SyncError) -> Void)? = nil, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.performDefaultHandling, nil); return
        }
        guard let serverTrust = challenge.protectionSpace.serverTrust else {
            let err = SyncError(code: .errTlsCertInvalid, message: "missing serverTrust for TLS challenge")
            onError?(err); recordTaskError(task.taskIdentifier, err); completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        switch evaluateServerTrust(serverTrust) {
        case .success(let cred): completionHandler(.useCredential, cred)
        case .failure(let err): onError?(err); recordTaskError(task.taskIdentifier, err); completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    func redirectBlockedError(_ statusCode: Int) -> SyncError {
        SyncError(code: .errRelayUnreachable, message: "relay HTTP redirect blocked for credential and SPKI pin safety", retryable: false, httpStatus: statusCode)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        handleChallenge(task: task, challenge: challenge, completionHandler: completionHandler)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        recordTaskError(task.taskIdentifier, redirectBlockedError(response.statusCode)); completionHandler(nil)
    }
}

internal final class TaskCaptureDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let parent: SyncSessionDelegate
    private let lock = NSLock()
    private var taskId: Int = -1
    private var capturedError: SyncError?

    init(parent: SyncSessionDelegate) { self.parent = parent }

    func urlSession(_ session: URLSession, didCreateTask task: URLSessionTask) { lock.lock(); taskId = task.taskIdentifier; lock.unlock() }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        lock.lock(); taskId = task.taskIdentifier; lock.unlock()
        parent.handleChallenge(task: task, challenge: challenge, onError: { err in
            self.lock.lock(); self.capturedError = err; self.lock.unlock()
        }, completionHandler: completionHandler)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        let err = parent.redirectBlockedError(response.statusCode)
        lock.lock(); taskId = task.taskIdentifier; capturedError = err; lock.unlock()
        parent.recordTaskError(task.taskIdentifier, err); completionHandler(nil)
    }

    func takeError() -> SyncError? {
        lock.lock(); let local = capturedError; capturedError = nil; let id = taskId; lock.unlock()
        if let local = local { _ = parent.takeTaskError(id); return local }
        return id >= 0 ? parent.takeTaskError(id) : nil
    }
}
