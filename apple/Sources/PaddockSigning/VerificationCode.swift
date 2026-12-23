import CryptoKit
import Foundation

/// The code a device waiting for approval shows next to its key, and an
/// owner's device shows for the same key before approving it (SPEC §34.2,
/// "Adding a device"). If the hub, or anything between, swapped the key, the
/// codes differ. 64 bits, so a hub can't grind a key of its own until the
/// codes match. Mirrors Go signing.VerificationCode; fixture
/// protocol/fixtures/roles/verification-codes.json.
///
/// SHA-256 over "paddock.verify.v1\n" + hubId + "\n" + the public key in DER
/// (SubjectPublicKeyInfo, 91 bytes for P-256); the first 8 bytes as 16
/// uppercase hex characters, shown as "7F3A-91C2-04BE-D6E5".
///
/// Always compute it from the public key the hub lists (the key the signed
/// set will contain), never take the hub's `verificationCode` field.
public enum VerificationCode {
    public static let type = "paddock.verify.v1"

    /// "7F3A91C204BED6E5", or nil when `publicKey` isn't base64 of a 65-byte X9.63 P-256 point.
    public static func of(publicKey: String, hubId: String) -> String? {
        guard let raw = Data(base64Encoded: publicKey), raw.count == 65 else { return nil }
        return of(x963: raw, hubId: hubId)
    }

    /// nil when `raw` isn't a P-256 point.
    public static func of(x963 raw: Data, hubId: String) -> String? {
        guard let key = try? P256.Signing.PublicKey(x963Representation: raw) else { return nil }
        var input = Data("\(type)\n\(hubId)\n".utf8)
        input.append(key.derRepresentation)
        return SHA256.hash(data: input).prefix(8).map { String(format: "%02X", $0) }.joined()
    }

    /// "7F3A-91C2-04BE-D6E5" for people.
    public static func display(_ code: String) -> String {
        guard code.count == 16 else { return code }
        let c = Array(code)
        return stride(from: 0, to: 16, by: 4).map { String(c[$0..<$0 + 4]) }.joined(separator: "-")
    }
}
