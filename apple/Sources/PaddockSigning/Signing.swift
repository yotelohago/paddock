import CryptoKit
import Foundation
import LocalAuthentication
import PaddockProtocol

/// Something that can sign command batches as an admin (SPEC §10).
public protocol AdminSigner: Sendable {
    /// 65-byte uncompressed X9.63 P-256 public key.
    var publicKeyX963: Data { get }
    /// Signs `data` (ECDSA P-256 / SHA-256) and returns the DER signature.
    /// `reason` is shown in the Touch ID / password prompt.
    func sign(_ data: Data, reason: String) async throws -> Data
    /// Signs several payloads with a single Touch ID / password prompt
    /// (one command sent to machines on several hubs).
    func signAll(_ data: [Data], reason: String) async throws -> [Data]
}

extension AdminSigner {
    public func signAll(_ data: [Data], reason: String) async throws -> [Data] {
        var out: [Data] = []
        for d in data { out.append(try await sign(d, reason: reason)) }
        return out
    }

    public var keyId: String { KeyID.of(publicKeyX963) }
    public var publicKeyBase64: String { publicKeyX963.base64EncodedString() }
}

public enum KeyID {
    /// Hex of the first 16 bytes of SHA-256 over the 65-byte X9.63 key.
    public static func of(_ x963: Data) -> String {
        SHA256.hash(data: x963).prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    /// "417f 2c30 9908 67ca …" for showing to people.
    public static func grouped(_ id: String) -> String {
        stride(from: 0, to: id.count, by: 4).map { i in
            let s = id.index(id.startIndex, offsetBy: i)
            return String(id[s..<id.index(s, offsetBy: min(4, id.count - i))])
        }.joined(separator: " ")
    }
}

public enum SigningError: LocalizedError, Equatable {
    case secureEnclaveUnavailable
    case cancelled
    case failed(String)

    public var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable: Self.noEnclave
        case .cancelled: "Authentication was cancelled."
        case .failed(let m): m
        }
    }

    #if targetEnvironment(simulator)
    static let noEnclave = "The Simulator has no Secure Enclave, so it can't hold an admin key. Pair from a real iPhone or Mac."
    #elseif os(iOS)
    static let noEnclave = "This device has no Secure Enclave, so it can't hold an admin key."
    #else
    static let noEnclave = "This Mac has no Secure Enclave (Apple Silicon or T2 required)."
    #endif
}

/// The admin key lives in the Secure Enclave and never leaves it. Every signature
/// requires user presence: Touch ID, or the login password as fallback.
/// `dataRepresentation` is an opaque, device-bound blob (safe to store in the
/// login keychain; useless on any other Mac). No Apple team entitlement needed.
public struct SecureEnclaveSigner: AdminSigner {
    public let dataRepresentation: Data
    public let publicKeyX963: Data

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Creates a new key. Creating does not prompt; signing does.
    public static func create() throws -> SecureEnclaveSigner {
        guard SecureEnclave.isAvailable else { throw SigningError.secureEnclaveUnavailable }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .userPresence], &error) else {
            throw SigningError.failed("access control: \(error!.takeRetainedValue())")
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        return SecureEnclaveSigner(dataRepresentation: key.dataRepresentation, publicKeyX963: key.publicKey.x963Representation)
    }

    /// Restores a key from its stored blob (no prompt).
    public init(dataRepresentation: Data) throws {
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: dataRepresentation)
        self.init(dataRepresentation: dataRepresentation, publicKeyX963: key.publicKey.x963Representation)
    }

    private init(dataRepresentation: Data, publicKeyX963: Data) {
        self.dataRepresentation = dataRepresentation
        self.publicKeyX963 = publicKeyX963
    }

    public func sign(_ data: Data, reason: String) async throws -> Data {
        try await signAll([data], reason: reason)[0]
    }

    /// One prompt for all payloads: the first signature authenticates the
    /// LAContext, and the following ones reuse that same context.
    public func signAll(_ data: [Data], reason: String) async throws -> [Data] {
        let blob = dataRepresentation
        // The Secure Enclave call blocks while the prompt is up: keep it off the main actor.
        return try await Task.detached(priority: .userInitiated) {
            let context = LAContext()
            context.localizedReason = reason
            do {
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
                return try data.map { try key.signature(for: $0).derRepresentation }
            } catch let e as LAError where e.code == .userCancel || e.code == .appCancel || e.code == .systemCancel {
                throw SigningError.cancelled
            } catch {
                let ns = error as NSError
                if ns.domain == LAError.errorDomain, ns.code == LAError.userCancel.rawValue { throw SigningError.cancelled }
                throw SigningError.failed("Signing failed: \(error.localizedDescription)")
            }
        }.value
    }
}

/// In-memory software key, for tests and previews only.
public struct SoftwareSigner: AdminSigner {
    private let key: P256.Signing.PrivateKey
    public var publicKeyX963: Data { key.publicKey.x963Representation }

    public init(rawRepresentation: Data? = nil) throws {
        key = try rawRepresentation.map(P256.Signing.PrivateKey.init(rawRepresentation:)) ?? P256.Signing.PrivateKey()
    }

    public func sign(_ data: Data, reason: String) async throws -> Data {
        try key.signature(for: data).derRepresentation
    }
}

public enum CommandSigning {
    /// Encodes and signs a batch. The signed bytes are exactly what is sent (base64).
    public static func sign(_ batch: BatchPayload, with signer: AdminSigner, reason: String) async throws -> Signed {
        try await signPayload(batch, signer: signer, reason: reason)
    }

    public static func sign(_ cancel: CancelPayload, with signer: AdminSigner, reason: String) async throws -> Signed {
        try await signPayload(cancel, signer: signer, reason: reason)
    }

    /// Signs a machine-secret bundle (assign, rotate or remove).
    public static func sign(_ secret: SecretPayload, with signer: AdminSigner, reason: String) async throws -> Signed {
        try await signPayload(secret, signer: signer, reason: reason)
    }

    /// Signs an admin key set (approve or remove an admin Mac).
    public static func sign(_ keySet: KeySetPayload, with signer: AdminSigner, reason: String) async throws -> Signed {
        try await signPayload(keySet, signer: signer, reason: reason)
    }

    /// The pairing proof for `PairRequest.proof` (SPEC §4.1): this key's
    /// signature over the code exactly as it will be sent, base64.
    public static func pairProof(code: String, with signer: AdminSigner, reason: String) async throws -> String {
        try await signer.sign(PairRequest.proofMessage(code: code), reason: reason).base64EncodedString()
    }

    /// Signs a hub backup request (owners only; one per backup).
    public static func sign(_ backup: BackupPayload, with signer: AdminSigner, reason: String) async throws -> Signed {
        try await signPayload(backup, signer: signer, reason: reason)
    }

    /// Signs several batches (one per hub) with a single prompt.
    public static func signAll(_ batches: [BatchPayload], with signer: AdminSigner, reason: String) async throws -> [Signed] {
        try await signAllPayloads(batches, signer: signer, reason: reason)
    }

    /// Signs several machine-secret bundles with a single prompt.
    public static func signAll(_ secrets: [SecretPayload], with signer: AdminSigner, reason: String) async throws -> [Signed] {
        try await signAllPayloads(secrets, signer: signer, reason: reason)
    }

    private static func signAllPayloads<T: Encodable>(_ values: [T], signer: AdminSigner, reason: String) async throws -> [Signed] {
        let enc = PaddockJSON.makeEncoder()
        let bytes = try values.map { try enc.encode($0) }
        let sigs = try await signer.signAll(bytes, reason: reason)
        return zip(bytes, sigs).map { Signed(payload: $0.base64EncodedString(), keyId: signer.keyId, signature: $1.base64EncodedString()) }
    }

    private static func signPayload<T: Encodable>(_ value: T, signer: AdminSigner, reason: String) async throws -> Signed {
        let bytes = try PaddockJSON.makeEncoder().encode(value)
        let sig = try await signer.sign(bytes, reason: reason)
        return Signed(payload: bytes.base64EncodedString(), keyId: signer.keyId, signature: sig.base64EncodedString())
    }

    /// Verifies a signed payload against a base64 X9.63 public key (used in tests and
    /// to double-check before sending).
    public static func verify(_ signed: Signed, publicKey: String) -> Bool {
        guard let pk = Data(base64Encoded: publicKey), let key = try? P256.Signing.PublicKey(x963Representation: pk),
              let payload = Data(base64Encoded: signed.payload), let sigData = Data(base64Encoded: signed.signature),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: sigData) else { return false }
        return KeyID.of(pk) == signed.keyId && key.isValidSignature(sig, for: payload)
    }
}

/// Hub backups (POST /api/v1/hub/backup): the body an owner's device sends.
public enum BackupSigning {
    /// base64 SHA-256 of "paddock.backup.v1\n" + hubId + "\n" + passphrase.
    public static func passphraseDigest(hubId: String, passphrase: String) -> String {
        Data(SHA256.hash(data: Data("\(BackupPayload.type)\n\(hubId)\n\(passphrase)".utf8))).base64EncodedString()
    }

    /// A signed, single-use backup request for `passphrase` (valid 5 minutes).
    public static func request(hubId: String, passphrase: String, with signer: AdminSigner, reason: String,
                               now: Date = .now) async throws -> BackupRequest {
        let p = BackupPayload(hubId: hubId, requestId: ULID.make(now), issuedAt: now, expiresAt: now.addingTimeInterval(300),
                              passphraseSHA256: passphraseDigest(hubId: hubId, passphrase: passphrase))
        return BackupRequest(passphrase: passphrase, request: try await CommandSigning.sign(p, with: signer, reason: reason))
    }
}
