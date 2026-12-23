import CryptoKit
import Foundation

/// The 6-digit code a device waiting for approval shows next to its key, and
/// an owner's device shows for the same key before approving it (SPEC §34.2,
/// "Adding a device"). If the hub, or anything between, swapped the key, the
/// codes differ. Mirrors Go signing.VerificationCode; fixture
/// protocol/fixtures/roles/verification-codes.json.
///
/// SHA-256 over "paddock.verify.v1\n" + hubId + "\n" + the 65-byte X9.63
/// public key; the first 8 bytes as a big-endian unsigned integer, mod
/// 1,000,000, as 6 digits with leading zeros.
///
/// Always compute it from the public key the hub lists (the key the signed
/// set will contain), never take the hub's `verificationCode` field.
public enum VerificationCode {
    public static let type = "paddock.verify.v1"

    /// "073315", or nil when `publicKey` isn't base64 of 65 bytes.
    public static func of(publicKey: String, hubId: String) -> String? {
        guard let raw = Data(base64Encoded: publicKey), raw.count == 65 else { return nil }
        return of(x963: raw, hubId: hubId)
    }

    public static func of(x963 raw: Data, hubId: String) -> String {
        var input = Data("\(type)\n\(hubId)\n".utf8)
        input.append(raw)
        let n = SHA256.hash(data: input).prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        let s = String(n % 1_000_000)
        return String(repeating: "0", count: 6 - s.count) + s
    }

    /// "073 315" for people.
    public static func display(_ code: String) -> String {
        code.count == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code
    }
}
