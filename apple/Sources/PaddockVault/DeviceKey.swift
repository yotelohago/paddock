import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// This Mac's vault key-agreement key in the Secure Enclave. Unwrapping the
/// vault key with it needs user presence (Touch ID, or the login password).
/// Separate from the admin signing key: the Secure Enclave keeps signing and
/// key-agreement keys apart. `dataRepresentation` is a device-bound blob.
public struct DeviceVaultKey: Sendable {
    public let dataRepresentation: Data
    public let publicKey: P256.KeyAgreement.PublicKey

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    public static func create() throws -> DeviceVaultKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .userPresence], &error) else {
            throw VaultError.malformed("access control: \(error!.takeRetainedValue())")
        }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return DeviceVaultKey(dataRepresentation: key.dataRepresentation, publicKey: key.publicKey)
    }

    public init(dataRepresentation: Data) throws {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: dataRepresentation)
        self.init(dataRepresentation: dataRepresentation, publicKey: key.publicKey)
    }

    private init(dataRepresentation: Data, publicKey: P256.KeyAgreement.PublicKey) {
        self.dataRepresentation = dataRepresentation
        self.publicKey = publicKey
    }

    /// Unlocks a vault (prompts for Touch ID). Runs off the main thread: the
    /// Secure Enclave call blocks while the prompt is shown.
    public func unlock(_ doc: VaultDocument, keyId: String, reason: String) async throws -> UnlockedVault {
        let blob = dataRepresentation
        return try await Task.detached(priority: .userInitiated) {
            let context = LAContext()
            context.localizedReason = reason
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: context)
            return try UnlockedVault.unlock(doc, keyId: keyId) { try key.sharedSecretFromKeyAgreement(with: $0) }
        }.value
    }
}
