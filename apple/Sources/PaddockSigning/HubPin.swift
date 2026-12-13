import CryptoKit
import Foundation
import Security

/// The hub's TLS identity is pinned by public key (SPEC §10): fingerprint = hex
/// SHA-256 of its public key (X9.63 for EC, PKCS#1 for RSA). Same as Go's tlspin.
public enum HubPin {
    private static let crockford = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public static func normalize(_ fp: String) -> String {
        var s = fp.trimmingCharacters(in: .whitespaces).lowercased()
        if s.hasPrefix("sha256:") { s.removeFirst(7) }
        return s.filter { $0 != " " && $0 != ":" && $0 != "-" }
    }

    /// "95e9 67bb 416e …" (first 32 hex characters).
    public static func grouped(_ fp: String) -> String {
        let s = Array(normalize(fp).prefix(32))
        return stride(from: 0, to: s.count, by: 4).map { String(s[$0..<min($0 + 4, s.count)]) }.joined(separator: " ")
    }

    /// Fingerprint of a certificate's public key: SHA-256 of its external
    /// representation, the uncompressed point for EC keys (the hub's own P-256
    /// key) and PKCS#1 for RSA (corporate certificates). Same as Go's tlspin.
    public static func fingerprint(of cert: SecCertificate) -> String? {
        guard let key = SecCertificateCopyKey(cert),
              let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              let type = attrs[kSecAttrKeyType as String] as? String,
              type == (kSecAttrKeyTypeECSECPrimeRandom as String) || type == (kSecAttrKeyTypeRSA as String),
              let raw = SecKeyCopyExternalRepresentation(key, nil) as Data? else { return nil }
        return SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined()
    }

    /// The 8-character pairing-code half derived from a fingerprint (first 40 bits).
    public static func pinPart(_ fp: String) -> String? {
        let hex = Array(normalize(fp))
        guard hex.count >= 10 else { return nil }
        var v: UInt64 = 0
        for i in stride(from: 0, to: 10, by: 2) {
            guard let b = UInt8(String(hex[i...i + 1]), radix: 16) else { return nil }
            v = v << 8 | UInt64(b)
        }
        return String((0..<8).map { crockford[Int((v >> UInt64(5 * (7 - $0))) & 31)] })
    }

    /// Uppercase, no separators, look-alikes mapped (O→0, I/L→1, U→V).
    public static func normalizeCode(_ code: String) -> String {
        String(code.uppercased().compactMap { c -> Character? in
            switch c {
            case "-", " ": nil
            case "O": "0"
            case "I", "L": "1"
            case "U": "V"
            default: c
            }
        })
    }

    /// Secret and pin halves of a pairing code ("SSSS-SSSS-PPPP-PPPP"); pin is nil for a no-TLS hub code.
    public static func splitCode(_ code: String) -> (secret: String, pin: String?) {
        let n = Array(normalizeCode(code))
        return n.count >= 16 ? (String(n[0..<8]), String(n[8..<16])) : (String(n), nil)
    }
}

/// URLSession delegate that trusts exactly the pinned hub key (CA and hostname are
/// not used: the pin is the identity). In pairing mode it accepts a key whose
/// fingerprint matches the pairing code's pin half and remembers it.
public final class PinningDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    public enum Mode: Sendable { case exact(String), pairingPrefix(String) }

    private let mode: Mode
    private let lock = NSLock()
    private var _observed: String?

    public init(_ mode: Mode) { self.mode = mode }

    /// Fingerprint of the last key that was accepted.
    public var observedFingerprint: String? { lock.withLock { _observed } }

    public func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge)
        async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first,
              let fp = HubPin.fingerprint(of: leaf) else {
            return (.cancelAuthenticationChallenge, nil)
        }
        let ok: Bool
        switch mode {
        case .exact(let want): ok = fp == HubPin.normalize(want)
        case .pairingPrefix(let pin): ok = HubPin.pinPart(fp) == HubPin.normalizeCode(pin)
        }
        guard ok else { return (.cancelAuthenticationChallenge, nil) }
        lock.withLock { _observed = fp }
        return (.useCredential, URLCredential(trust: trust))
    }
}
