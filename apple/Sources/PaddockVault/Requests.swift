import CryptoKit
import Foundation

// Adding another admin Mac to a vault. The new Mac can't open the vault, so
// it asks: it puts a WrapRequest (public data only) into the document, signed
// with its admin signing key. A Mac that has the vault open checks the
// signature against that Mac's approved admin key and, after a person
// allows it, wraps the vault key to the requested key-agreement key. A hub
// can't get a key of its own in: it has no approved admin key to sign with,
// and someone has to click Allow.

public struct WrapRequest: Codable, Sendable, Equatable, Identifiable {
    /// The requesting Mac's admin key id and name.
    public var keyId: String
    public var deviceName: String
    /// Its vault key-agreement public key (X9.63, base64): what to wrap to.
    public var agreementKey: String
    /// Its admin signing public key (X9.63, base64) and the ECDSA (DER) signature.
    public var signingKey: String
    public var signature: String
    public var requestedAt: Date
    public var id: String { keyId }

    /// What the requesting Mac signs.
    public static func message(vaultId: String, keyId: String, agreementKey: String, requestedAt: Date) -> Data {
        Data("paddock.vault.request.v1|\(vaultId)|\(keyId)|\(agreementKey)|\(Int(requestedAt.timeIntervalSince1970))".utf8)
    }

    public init(keyId: String, deviceName: String, agreementKey: String, signingKey: String, signature: String, requestedAt: Date) {
        self.keyId = keyId; self.deviceName = deviceName; self.agreementKey = agreementKey
        self.signingKey = signingKey; self.signature = signature; self.requestedAt = requestedAt
    }

    /// Checks the signature and that the key id belongs to the signing key.
    public func verify(vaultId: String) -> Bool {
        guard let pk = Data(base64Encoded: signingKey), let key = try? P256.Signing.PublicKey(x963Representation: pk),
              let sigData = Data(base64Encoded: signature), let sig = try? P256.Signing.ECDSASignature(derRepresentation: sigData),
              SHA256.hash(data: pk).prefix(16).map({ String(format: "%02x", $0) }).joined() == keyId else { return false }
        return key.isValidSignature(sig, for: Self.message(vaultId: vaultId, keyId: keyId, agreementKey: agreementKey, requestedAt: requestedAt))
    }
}

extension VaultDocument {
    /// Adds (or replaces) this Mac's request; doesn't need the vault open.
    public mutating func addRequest(_ r: WrapRequest) {
        var list = requests ?? []
        list.removeAll { $0.keyId == r.keyId }
        list.append(r)
        requests = list
        updatedAt = .now
    }

    /// Withdraws this device's own pending request; doesn't need the vault
    /// open. Save the result with the revision it was fetched at: a device
    /// without access may send the (restricted) document it got with only
    /// its own request removed, and the hub refuses anything else.
    /// false: there was no request with this key id.
    @discardableResult
    public mutating func withdrawRequest(keyId: String) -> Bool {
        guard var list = requests, list.contains(where: { $0.keyId == keyId }) else { return false }
        list.removeAll { $0.keyId == keyId }
        requests = list.isEmpty ? nil : list
        updatedAt = .now
        return true
    }

    /// Requests from Macs that don't have access yet.
    public var openRequests: [WrapRequest] {
        (requests ?? []).filter { r in !wraps.contains { $0.kind == .secureEnclave && $0.keyId == r.keyId } }
    }
}

extension UnlockedVault {
    /// Grants a request: verifies it, checks the signing key is the one the
    /// hub lists for that approved admin Mac, then wraps the vault key.
    public mutating func grant(_ r: WrapRequest, approvedSigningKey: String) throws {
        guard r.signingKey == approvedSigningKey, r.verify(vaultId: document.vaultId),
              let ka = Data(base64Encoded: r.agreementKey) else {
            throw VaultError.malformed("the request from \(r.deviceName) isn't signed by its approved admin key")
        }
        try addDeviceWrap(recipient: P256.KeyAgreement.PublicKey(x963Representation: ka), keyId: r.keyId, deviceName: r.deviceName)
        removeRequest(keyId: r.keyId)
    }

    public mutating func removeRequest(keyId: String) {
        document.requests?.removeAll { $0.keyId == keyId }
        if document.requests?.isEmpty == true { document.requests = nil }
    }
}
