import CryptoKit
import Foundation
import PaddockProtocol

/// Seals a machine secret (SPEC §26) to an agent's public key with HPKE,
/// the same suites the agent opens with Go's crypto/hpke:
/// - xwing: X-Wing (ML-KEM-768 + X25519), HKDF-SHA256, AES-256-GCM, on
///   macOS 26 and later (post-quantum);
/// - x25519: DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305, otherwise.
/// The output is the encapsulated key followed by the ciphertext.
public enum MachineSecretSealer {
    public enum SealError: Error, LocalizedError {
        case noUsableKey
        case badKey(String)
        public var errorDescription: String? {
            switch self {
            case .noUsableKey: "The machine hasn't reported a key for secrets (read-only or older agent)."
            case .badKey(let k): "The machine's \(k) key is malformed."
            }
        }
    }

    /// Which of the agent's keys this Mac uses: X-Wing when available.
    public static func preferredKey(_ keys: [SecretKey]) -> SecretKey? {
        #if compiler(>=6.2)
        if #available(macOS 26.0, iOS 26.0, *), let k = keys.first(where: { $0.kem == SecretKEM.xwing }) { return k }
        #endif
        return keys.first { $0.kem == SecretKEM.x25519 }
    }

    /// Seals value for one machine; returns its signed-bundle entry and the
    /// base64 ciphertext to send next to the bundle.
    public static func seal(_ value: Data, to keys: [SecretKey], hubId: String, machineId: String, name: String,
                            version: Int64) throws -> (target: SecretTarget, ciphertext: String) {
        guard let key = preferredKey(keys) else { throw SealError.noUsableKey }
        guard let raw = Data(base64Encoded: key.key) else { throw SealError.badKey(key.kem) }
        let info = SecretPayload.info(hubId: hubId, machineId: machineId, name: name, version: version)
        let sealed = try seal(value, kem: key.kem, publicKey: raw, info: info)
        let digest = Data(SHA256.hash(data: sealed)).base64EncodedString()
        return (SecretTarget(machineId: machineId, kem: key.kem, digest: digest), sealed.base64EncodedString())
    }

    static func seal(_ value: Data, kem: String, publicKey raw: Data, info: Data) throws -> Data {
        var sender: HPKE.Sender
        switch kem {
        case SecretKEM.x25519:
            let pk = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw)
            sender = try HPKE.Sender(recipientKey: pk, ciphersuite: .Curve25519_SHA256_ChachaPoly, info: info)
        case SecretKEM.xwing:
            #if compiler(>=6.2)
            guard #available(macOS 26.0, iOS 26.0, *) else { throw SealError.noUsableKey }
            let pk = try XWingMLKEM768X25519.PublicKey(rawRepresentation: raw)
            sender = try HPKE.Sender(recipientKey: pk, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info)
            #else
            throw SealError.noUsableKey
            #endif
        default:
            throw SealError.noUsableKey
        }
        return sender.encapsulatedKey + (try sender.seal(value))
    }

    /// A new version number for a name: milliseconds since 1970, always
    /// above the last one used.
    public static func nextVersion(after last: Int64?) -> Int64 {
        max(Int64(Date().timeIntervalSince1970 * 1000), (last ?? 0) + 1)
    }
}
