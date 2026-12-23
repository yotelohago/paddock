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

    /// A pairing code's 8-character pin half: the first 40 bits of
    /// HMAC-SHA256 keyed with the code's secret half (its 8 normalized
    /// characters, ASCII) over "paddock.pairing.pin.v2\n" + the hub key's
    /// fingerprint (64 lowercase hex characters), in Crockford base32. Fresh
    /// for every code and impossible to compute without the secret half, so
    /// an interceptor can't grind a key against the hub's public, long-lived
    /// fingerprint ahead of time. Same as Go's auth.PinPart (fixture
    /// protocol/fixtures/tls/pairing-pins.json). Nil for anything but a full
    /// fingerprint.
    public static func pinPart(fingerprint fp: String, secret: String) -> String? {
        let hex = normalize(fp)
        guard hex.count == 64, hex.allSatisfy(\.isHexDigit) else { return nil }
        let mac = HMAC<SHA256>.authenticationCode(for: Data("paddock.pairing.pin.v2\n\(hex)".utf8),
                                                  using: SymmetricKey(data: Data(normalizeCode(secret).utf8)))
        var v: UInt64 = 0
        for b in Data(mac).prefix(5) { v = v << 8 | UInt64(b) }
        return String((0..<8).map { crockford[Int((v >> UInt64(5 * (7 - $0))) & 31)] })
    }

    /// Whether a key with fingerprint `fp` is the one a typed pairing code
    /// names (false for a code without a pin half).
    public static func codeMatches(_ code: String, fingerprint fp: String) -> Bool {
        let (secret, pin) = splitCode(code)
        guard let pin, let want = pinPart(fingerprint: fp, secret: secret) else { return false }
        return want == pin
    }

    /// Pairing sends the one-time code before anything is pinned: only over
    /// https (where the code's pin half checks the hub's key), or plain http
    /// to this machine (loopback). Anything else could hand the code to
    /// whoever is on the network.
    public static func pairingURLAllowed(_ url: URL) -> Bool {
        switch url.scheme?.lowercased() {
        case "https": return true
        case "http":
            guard let host = url.host(percentEncoded: false)?.lowercased() else { return false }
            let h = host.hasPrefix("[") ? String(host.dropFirst().dropLast()) : host
            let octets = h.split(separator: ".", omittingEmptySubsequences: false)
            let ipv4Loopback = octets.count == 4 && octets[0] == "127"
                && octets.allSatisfy { !$0.isEmpty && $0.count <= 3 && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) && (Int($0) ?? 256) <= 255 }
            return h == "localhost" || h == "::1" || ipv4Loopback
        default: return false
        }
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
/// fingerprint the pairing code names (`HubPin.codeMatches`) and remembers it.
public final class PinningDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    /// `pairing`: the whole typed code (secret and pin halves).
    public enum Mode: Sendable { case exact(String), pairing(code: String) }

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
        case .pairing(let code): ok = HubPin.codeMatches(code, fingerprint: fp)
        }
        guard ok else { return (.cancelAuthenticationChallenge, nil) }
        lock.withLock { _observed = fp }
        return (.useCredential, URLCredential(trust: trust))
    }
}
