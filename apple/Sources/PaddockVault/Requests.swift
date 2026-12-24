import CryptoKit
import Foundation
import PaddockProtocol

// Adding another admin device to a vault. The new device can't open the
// vault, so it asks: it puts a WrapRequest (public data only) into the
// document, signed with its admin signing key. A device that has the vault
// open checks the signature and that the signing key is in the admin key set
// it verified itself (KeySetVerifier, never the hub's device list) with a
// role that reads the vault; both devices show the request's access code
// (VaultAccessCode) and, after a person compares them and allows it, it
// wraps the vault key to the requested key-agreement key and lists the
// device (Holders.swift). A hub can't get a key of its own in: it has no key
// in the verified set to sign with, and someone has to click Allow.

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
    /// Grants a request: it must be signed by its own key (`verify`), that key
    /// must be the one `keySet` has for its key id, with a role that reads
    /// the vault, and `keyId` (this device) must be a writer in it. `keySet`
    /// is the set this device verified (KeySetVerifier), never the hub's
    /// device list. Show `r.accessCode(vaultId:)` and have the person compare
    /// it with the code on the requesting device before calling this. Wraps
    /// the vault key to the requested key and lists the device with its
    /// request (signed by `signRecords` before saving).
    public mutating func grant(_ r: WrapRequest, keySet: [AdminKey], by keyId: String, now: Date = .now) throws {
        guard VaultWriters(keySet: keySet).writers[keyId] != nil else {
            throw VaultError.notAllowed("This device's role can't allow access to the vault.")
        }
        guard r.verify(vaultId: document.vaultId), let recipient = VaultHolder.Payload(r).agreementPublicKey else {
            throw VaultError.notAllowed("The request from \(r.deviceName) isn't signed by its own admin key.")
        }
        guard let k = keySet.first(where: { $0.keyId == r.keyId }), Self.sameKey(k.publicKey, r.signingKey) else {
            throw VaultError.notAllowed("\(r.deviceName) isn't an approved device in the key set this device verified.")
        }
        guard RoleRights.of(k.role).vaultRead else {
            throw VaultError.notAllowed("\(r.deviceName)'s role can't read the vault.")
        }
        try writeHolder(keyId: r.keyId, payload: VaultHolder.Payload(r), by: keyId, now: now)
        try addDeviceWrap(recipient: recipient, keyId: r.keyId, deviceName: r.deviceName)
        removeRequest(keyId: r.keyId)
    }

    public mutating func removeRequest(keyId: String) {
        document.requests?.removeAll { $0.keyId == keyId }
        if document.requests?.isEmpty == true { document.requests = nil }
    }
}

/// The code both devices show before a vault access request is allowed: the
/// requesting device for its own keys, the allowing device for the request
/// it is about to grant. If they differ, the request isn't the one the device
/// made: deny it. SHA-256 over "paddock.vault.access.v1\n" + vaultId + "\n"
/// + the admin signing public key (65-byte X9.63) + the vault agreement
/// public key (65-byte X9.63); the first 8 bytes as 16 uppercase hex
/// characters, shown as "7F3A-91C2-04BE-D6E5". 64 bits, like the pairing
/// verification code, so nobody can grind a key until the codes match.
/// Fixture: protocol/fixtures/vault/access-codes.json.
public enum VaultAccessCode {
    public static let type = "paddock.vault.access.v1"

    /// nil when either key isn't base64 of a 65-byte X9.63 P-256 point.
    public static func of(vaultId: String, signingKey: String, agreementKey: String) -> String? {
        guard let s = Data(base64Encoded: signingKey), s.count == 65, (try? P256.Signing.PublicKey(x963Representation: s)) != nil,
              let a = Data(base64Encoded: agreementKey), a.count == 65, (try? P256.KeyAgreement.PublicKey(x963Representation: a)) != nil
        else { return nil }
        var input = Data("\(type)\n\(vaultId)\n".utf8)
        input.append(s)
        input.append(a)
        return SHA256.hash(data: input).prefix(8).map { String(format: "%02X", $0) }.joined()
    }

    /// "7F3A-91C2-04BE-D6E5" for people.
    public static func display(_ code: String) -> String {
        guard code.count == 16 else { return code }
        let c = Array(code)
        return stride(from: 0, to: 16, by: 4).map { String(c[$0..<$0 + 4]) }.joined(separator: "-")
    }
}

extension WrapRequest {
    /// This request's VaultAccessCode.
    public func accessCode(vaultId: String) -> String? {
        VaultAccessCode.of(vaultId: vaultId, signingKey: signingKey, agreementKey: agreementKey)
    }
}
