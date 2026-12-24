import CryptoKit
import Foundation
import PaddockProtocol
@testable import PaddockVault

/// An admin device for tests: its admin signing key and its vault
/// key-agreement key, in software (the apps keep both in the Secure Enclave).
struct TestDevice {
    let name: String
    let role: String?
    let signing: P256.Signing.PrivateKey
    let agreement: P256.KeyAgreement.PrivateKey

    init(_ name: String, role: String? = nil, signing: P256.Signing.PrivateKey = .init(), agreement: P256.KeyAgreement.PrivateKey = .init()) {
        self.name = name; self.role = role; self.signing = signing; self.agreement = agreement
    }

    var signingX963: Data { signing.publicKey.x963Representation }
    var keyId: String { SHA256.hash(data: signingX963).prefix(16).map { String(format: "%02x", $0) }.joined() }
    var adminKey: AdminKey { AdminKey(keyId: keyId, publicKey: signingX963.base64EncodedString(), deviceName: name, role: role) }

    /// Its signed access request for `vaultId` (what it adds to the document).
    func request(_ vaultId: String, agreementKey: P256.KeyAgreement.PublicKey? = nil, at: Date = Date(timeIntervalSince1970: 1_798_020_000)) throws -> WrapRequest {
        let ka = (agreementKey ?? agreement.publicKey).x963Representation.base64EncodedString()
        let sig = try signing.signature(for: WrapRequest.message(vaultId: vaultId, keyId: keyId, agreementKey: ka, requestedAt: at))
        return WrapRequest(keyId: keyId, deviceName: name, agreementKey: ka, signingKey: signingX963.base64EncodedString(),
                           signature: sig.derRepresentation.base64EncodedString(), requestedAt: at)
    }

    func signAll(_ d: [Data]) async throws -> [Data] { try d.map { try signing.signature(for: $0).derRepresentation } }

    func open(_ doc: VaultDocument) throws -> UnlockedVault {
        try UnlockedVault.unlock(doc, keyId: keyId) { try agreement.sharedSecretFromKeyAgreement(with: $0) }
    }
}
