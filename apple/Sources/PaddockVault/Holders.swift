import CryptoKit
import Foundation
import PaddockProtocol

// The device list (`holders`, SPEC §17 and §34.2; docs/vault.md, "The device
// list"). A Secure Enclave wrap says nothing trustworthy about who it is for:
// its `recipient` and `deviceName` are plaintext the hub can change, and a hub
// can add wraps of its own. The device list is the vault's own record of who
// has access, with three locks:
//
// - each entry is sealed under the vault key (AES-256-GCM, additional data
//   `paddock.vault.holder.v1|<vaultId>|<keyId>|<revision>|g<generation>|
//   active|removed`), so only a device holding the key can write one;
// - an active entry holds the device's own signed access request (its admin
//   signing key over its vault agreement key, `WrapRequest.message`), so
//   nobody but that device can bind a key to its key id, and a key change
//   wraps to the key in the request, never to a wrap's `recipient`;
// - each entry carries `sig`, its writer's admin signature (like records), so
//   devices that verified the key set apply only changes made by a writer, or
//   by the device itself about itself.
//
// A removal stays in the list as a removed entry, so no merge brings the
// device's wrap back. Fixture: protocol/fixtures/vault/holders.json.

/// One device's entry in the vault's device list, as stored.
public struct VaultHolder: Codable, Sendable, Equatable, Identifiable {
    /// The device's admin key id (its wrap's `keyId`).
    public var keyId: String
    public var revision: Int
    public var updatedAt: Date
    /// Admin key id of the device that wrote this entry: the one that allowed
    /// it or changed the key, or the device itself.
    public var updatedBy: String
    /// The device's access was removed: the entry stays, so merges don't bring it back.
    public var removed: Bool?
    /// The entry's content (an active entry: `Payload` as JSON; a removal:
    /// empty), sealed under the vault key.
    public var sealed: Sealed
    /// The writer's signature: base64 DER ECDSA P-256/SHA-256 by `updatedBy`
    /// over `signedBytes`. Added by `signRecords` before saving.
    public var sig: String?
    public var id: String { keyId }

    public static let type = "paddock.vault.holder.v1"

    /// What an active entry holds: the device's own signed access request
    /// (WrapRequest), with `requestedAt` in whole Unix seconds as signed.
    struct Payload: Codable, Equatable, Sendable {
        var keyId: String
        var deviceName: String
        var signingKey: String
        var agreementKey: String
        var requestedAt: Int64
        var signature: String

        init(_ r: WrapRequest) {
            keyId = r.keyId; deviceName = r.deviceName; signingKey = r.signingKey; agreementKey = r.agreementKey
            requestedAt = Int64(r.requestedAt.timeIntervalSince1970); signature = r.signature
        }

        var request: WrapRequest {
            WrapRequest(keyId: keyId, deviceName: deviceName, agreementKey: agreementKey, signingKey: signingKey,
                        signature: signature, requestedAt: Date(timeIntervalSince1970: TimeInterval(requestedAt)))
        }

        var agreementPublicKey: P256.KeyAgreement.PublicKey? {
            Data(base64Encoded: agreementKey).flatMap { try? P256.KeyAgreement.PublicKey(x963Representation: $0) }
        }
    }

    /// The sealed part's additional data.
    static func aad(vaultId: String, keyId: String, revision: Int, generation: Int, removed: Bool) -> Data {
        Data("\(type)|\(vaultId)|\(keyId)|\(revision)|g\(generation)|\(removed ? "removed" : "active")".utf8)
    }

    /// What the writer signs: these lines joined by "\n": the type, vaultId,
    /// keyGeneration, keyId, revision, updatedAt as Unix milliseconds,
    /// updatedBy, removed (1|0), hex SHA-256 of `sealed.box`.
    public func signedBytes(vaultId: String, generation: Int) -> Data {
        let digest = SHA256.hash(data: Data(sealed.box.utf8)).map { String(format: "%02x", $0) }.joined()
        let lines = [Self.type, vaultId, String(generation), keyId, String(revision), String(VaultRecord.milliseconds(updatedAt)),
                     updatedBy, removed == true ? "1" : "0", digest]
        return Data(lines.joined(separator: "\n").utf8)
    }

    /// The signature verifies for this public key (65-byte X9.63).
    public func hasValidSignature(vaultId: String, generation: Int, publicKeyX963: Data) -> Bool {
        guard let sig, let der = Data(base64Encoded: sig), let s = try? P256.Signing.ECDSASignature(derRepresentation: der),
              let key = try? P256.Signing.PublicKey(x963Representation: publicKeyX963) else { return false }
        return key.isValidSignature(s, for: signedBytes(vaultId: vaultId, generation: generation))
    }
}

extension VaultHolder: VersionedEntry {}

/// A device's access as the vault proves it (`UnlockedVault.accessList`).
public struct VaultDeviceAccess: Sendable, Equatable, Identifiable {
    public enum Status: String, Sendable, Equatable {
        /// Listed with its own signed request, its wrap is to that key, and it
        /// is in the verified key set with a role that reads the vault: it
        /// keeps access when the key changes.
        case verified
        /// A wrap the device list doesn't have (added before the list, by an
        /// app too old to write it, or by the hub): it can't be checked.
        case unlisted
        /// Listed, but its wrap is to another key than the one it asked for.
        case wrongKey
        /// An entry that doesn't open or whose request doesn't verify.
        case invalid
        /// The list says its access was removed (and the wrap is still there).
        case removed
        /// Listed, but it has no wrap any more (it gave its access up).
        case noWrap
        /// Not in the verified key set (removed from the hub), or with another key.
        case notInKeySet
        /// In the key set, with a role that can't read the vault.
        case roleCantRead
    }
    public var keyId: String
    /// From the device list when it is listed; otherwise the wrap's
    /// (unauthenticated) name.
    public var deviceName: String
    public var status: Status
    public var hasWrap: Bool
    public var id: String { keyId }
}

/// Who keeps access across a key change (`changeKeyPlan`, `changeKey`).
public struct VaultKeyChange: Sendable, Equatable {
    /// Devices the new key is wrapped to.
    public var kept: [VaultDeviceAccess]
    /// Devices with a wrap now that won't get the new key, and why: they must
    /// ask for access again.
    public var dropped: [VaultDeviceAccess]
    /// Items that don't decrypt and are left out of the new generation.
    public var unreadableItems: [String]
}

extension UnlockedVault {
    enum HolderState {
        case none
        case invalid(VaultHolder)
        case removed(VaultHolder)
        case active(VaultHolder, VaultHolder.Payload)

        var isAuthentic: Bool {
            switch self {
            case .removed, .active: true
            case .none, .invalid: false
            }
        }

        var isRemoved: Bool {
            if case .removed = self { true } else { false }
        }
    }

    /// The entry for `keyId` in this copy's device list, opened.
    func holderState(_ keyId: String) -> HolderState {
        guard let h = document.holders?.first(where: { $0.keyId == keyId }) else { return .none }
        return holderState(of: h)
    }

    /// Opens an entry: sealed under this vault key for its key id, revision,
    /// generation and state; an active one names its own key id and carries
    /// a request that verifies (signed by the key the key id is the hash of).
    func holderState(of h: VaultHolder) -> HolderState {
        let removed = h.removed == true
        let aad = VaultHolder.aad(vaultId: document.vaultId, keyId: h.keyId, revision: h.revision, generation: document.generation, removed: removed)
        guard let plain = try? Wrapping.open(h.sealed, with: key, aad: aad) else { return .invalid(h) }
        if removed { return .removed(h) }
        guard let p = try? JSONDecoder().decode(VaultHolder.Payload.self, from: plain), p.keyId == h.keyId,
              p.request.verify(vaultId: document.vaultId), p.agreementPublicKey != nil else { return .invalid(h) }
        return .active(h, p)
    }

    /// Writes `keyId`'s entry (nil payload: a removal), one revision higher
    /// than the current one unless `revision` is given. Unsigned until `signRecords`.
    mutating func writeHolder(keyId: String, payload: VaultHolder.Payload?, revision: Int? = nil, by writer: String, now: Date) throws {
        let now = VaultRecord.wholeMilliseconds(now)
        let current = document.holders?.first { $0.keyId == keyId }
        let revision = revision ?? ((current?.revision ?? 0) + 1)
        let plain = try payload.map { try JSONEncoder.canonical.encode($0) } ?? Data()
        let aad = VaultHolder.aad(vaultId: document.vaultId, keyId: keyId, revision: revision, generation: document.generation, removed: payload == nil)
        let h = VaultHolder(keyId: keyId, revision: revision, updatedAt: now, updatedBy: writer, removed: payload == nil ? true : nil,
                            sealed: try Wrapping.seal(plain, with: key, aad: aad), sig: nil)
        var list = document.holders ?? []
        list.removeAll { $0.keyId == keyId }
        list.append(h)
        document.holders = list.sorted { $0.keyId < $1.keyId }
        document.updatedAt = max(document.updatedAt, now)
    }

    static func sameKey(_ a: String?, _ b: String?) -> Bool {
        guard let a = a.flatMap({ Data(base64Encoded: $0) }), let b = b.flatMap({ Data(base64Encoded: $0) }) else { return false }
        return a == b
    }

    private func wrap(_ keyId: String) -> KeyWrap? {
        document.wraps.first { $0.kind == .secureEnclave && $0.keyId == keyId }
    }

    // MARK: public

    /// This device is in the device list with its own request, and its wrap
    /// is to the key it asked for. If not (a vault from before the list, or
    /// a wrap added after opening with the recovery key), list it with
    /// `addOwnAccess` before saving.
    public func isListed(keyId: String) -> Bool {
        guard case .active(_, let p) = holderState(keyId), let w = wrap(keyId) else { return false }
        return Self.sameKey(w.recipient, p.agreementKey)
    }

    /// Lists this device from its own signed request for its own agreement
    /// key, and wraps the vault key to that key: the vault's creator, a device
    /// that opened the vault with the recovery key, and a device that had
    /// access before the device list existed (on its first save). Refused
    /// when another device removed this one: it must ask, and be allowed.
    public mutating func addOwnAccess(_ own: WrapRequest, now: Date = .now) throws {
        guard own.verify(vaultId: document.vaultId), let recipient = VaultHolder.Payload(own).agreementPublicKey else {
            throw VaultError.notAllowed("This device's request isn't signed by its own admin key.")
        }
        switch holderState(own.keyId) {
        case .removed(let h) where h.updatedBy != own.keyId:
            throw VaultError.notAllowed("Another device removed this device's vault access: ask for access again.")
        case .active(_, let p) where Self.sameKey(p.agreementKey, own.agreementKey) && Self.sameKey(p.signingKey, own.signingKey):
            break // listed already
        default:
            try writeHolder(keyId: own.keyId, payload: VaultHolder.Payload(own), by: own.keyId, now: now)
        }
        if !Self.sameKey(wrap(own.keyId)?.recipient, own.agreementKey) {
            try addDeviceWrap(recipient: recipient, keyId: own.keyId, deviceName: own.deviceName)
        }
        removeRequest(keyId: own.keyId)
    }

    /// Removes a device's access: its wrap and request go, and its entry in
    /// the device list becomes a removal written by `keyId` (signed by
    /// `signRecords`), so no merge brings the wrap back. The vault key
    /// doesn't change: a removed device may still have it (`changeKey`).
    public mutating func removeAccess(keyId target: String, by keyId: String, now: Date = .now) {
        removeDeviceWrap(keyId: target)
        removeRequest(keyId: target)
        // Sealing an empty box can't fail; if it did, the entry stays as it
        // was and the missing wrap still keeps the device out of a key change.
        try? writeHolder(keyId: target, payload: nil, by: keyId, now: now)
    }

    /// Every device that has a wrap or an entry in the device list, and what
    /// the vault proves about it, against `keySet`: the keys of the set this
    /// device verified (KeySetVerifier), never the hub's device list. Names
    /// come from the device list when the device is in it.
    public func accessList(keySet: [AdminKey]) -> [VaultDeviceAccess] {
        let keys = Dictionary(keySet.map { ($0.keyId, $0) }) { a, _ in a }
        var ids = Set(document.wraps.filter { $0.kind == .secureEnclave }.compactMap(\.keyId))
        ids.formUnion((document.holders ?? []).map(\.keyId))
        return ids.map { id -> VaultDeviceAccess in
            let w = wrap(id)
            func entry(_ name: String?, _ s: VaultDeviceAccess.Status) -> VaultDeviceAccess {
                VaultDeviceAccess(keyId: id, deviceName: name ?? w?.deviceName ?? "", status: s, hasWrap: w != nil)
            }
            switch holderState(id) {
            case .none: return entry(nil, .unlisted)
            case .invalid: return entry(nil, .invalid)
            case .removed: return entry(nil, .removed)
            case .active(_, let p):
                guard let w else { return entry(p.deviceName, .noWrap) }
                guard Self.sameKey(w.recipient, p.agreementKey) else { return entry(p.deviceName, .wrongKey) }
                guard let k = keys[id], Self.sameKey(k.publicKey, p.signingKey) else { return entry(p.deviceName, .notInKeySet) }
                guard RoleRights.of(k.role).vaultRead else { return entry(p.deviceName, .roleCantRead) }
                return entry(p.deviceName, .verified)
            }
        }.sorted { ($0.deviceName, $0.keyId) < ($1.deviceName, $1.keyId) }
    }

    /// What `changeKey` would do with this key set: show it before asking
    /// for the new recovery key.
    public func changeKeyPlan(keySet: [AdminKey]) -> VaultKeyChange {
        let all = accessList(keySet: keySet)
        let unreadable = document.items.filter { $0.deleted != true && !opens($0) }.map(\.id)
        return VaultKeyChange(kept: all.filter { $0.status == .verified },
                              dropped: all.filter { $0.status != .verified && $0.hasWrap },
                              unreadableItems: unreadable)
    }
}
