import CommonCrypto
import CryptoKit
import Foundation
import PaddockProtocol

// Paddock vault (SPEC §17): connection details, SSH keys and passwords,
// encrypted on the admin Mac. The hub (and backups, and export files) only
// ever hold ciphertext. Format: docs/vault.md.
//
// - A random 256-bit vault key (VK) encrypts every item with AES-256-GCM.
// - VK is wrapped several ways; any one unlocks the vault:
//   * to each admin Mac's Secure Enclave key-agreement key (Touch ID),
//   * with the recovery key (256 random bits the user saves at setup),
//   * optionally with a passphrase (PBKDF2-HMAC-SHA256, 600 000 rounds).
// - Each item has two sealed parts: "meta" (label, user, public key: readable
//   while the vault is unlocked) and "secret" (private key, password: the app
//   asks for Touch ID again to reveal or copy it).
// - Every ciphertext is bound (AES-GCM additional data) to the vault id, item
//   id, part and revision, so a hub can't swap or roll back items unnoticed.
// - The device list (`holders`, Holders.swift) says, under the vault key,
//   which devices have access and to which key: wraps it doesn't list are
//   never merged in or re-wrapped to.

public enum VaultError: Error, Equatable, LocalizedError {
    case wrongKey
    case noUsableWrap
    case badRecoveryKey
    case malformed(String)
    /// The vault key was changed (on another device) since this copy was opened:
    /// lock and open it again.
    case keyChanged
    /// The hub served an older copy than this device has already seen (an
    /// older key generation, or an older revision of an item or device entry).
    case rolledBack(String)
    /// An access change this device won't make: the device isn't in the
    /// verified key set, its role doesn't allow it, its request isn't signed…
    case notAllowed(String)

    public var errorDescription: String? {
        switch self {
        case .wrongKey: "That key doesn't open this vault."
        case .noUsableWrap: "This Mac has no way to open the vault: use the recovery key."
        case .badRecoveryKey: "That isn't a valid recovery key (13 groups of 4 characters)."
        case .malformed(let s): "The vault is damaged: \(s)"
        case .keyChanged: "The vault key was changed on another device: open the vault again."
        case .rolledBack(let s): "The hub sent an older copy of the vault than this device has already seen (\(s)). Nothing was changed."
        case .notAllowed(let s): s
        }
    }
}

// MARK: - document (what the hub stores)

/// The encrypted vault, as stored on the hub and in export files.
public struct VaultDocument: Codable, Sendable, Equatable {
    public static let format = 1
    public var format: Int
    public var vaultId: String
    public var items: [VaultRecord]
    public var wraps: [KeyWrap]
    /// Admin Macs asking for access (public data; see WrapRequest).
    public var requests: [WrapRequest]?
    public var updatedAt: Date
    /// How many times the vault key was changed (absent: 0). From 1 on, every
    /// wrap and item is bound to it, and copies of different generations
    /// never merge: a device still holding an older key can't write.
    public var keyGeneration: Int?
    /// The devices with access, authenticated under the vault key (absent in
    /// vaults written before it; see Holders.swift and docs/vault.md).
    public var holders: [VaultHolder]?

    public var generation: Int { keyGeneration ?? 0 }

    public init(vaultId: String = UUID().uuidString.lowercased(), items: [VaultRecord] = [], wraps: [KeyWrap] = [], updatedAt: Date = .now) {
        self.format = Self.format; self.vaultId = vaultId; self.items = items; self.wraps = wraps; self.updatedAt = updatedAt
    }
}

/// One item as stored: only its id, revision and times are visible.
public struct VaultRecord: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var revision: Int
    public var updatedAt: Date
    /// Admin key id of the Mac that wrote it (who changed what, for merges and audit).
    public var updatedBy: String
    /// A deleted item keeps its id and revision (so merges don't bring it back).
    public var deleted: Bool?
    /// The sealed meta; for a deleted item, an empty box sealed as part
    /// "tombstone", so only a device holding the vault key can delete.
    public var meta: Sealed?
    public var secret: Sealed?
    /// The writer's signature (SPEC §34.2): base64 DER ECDSA P-256/SHA-256 by
    /// the admin key `updatedBy` over `signedBytes`. Absent on records from
    /// before roles (still readable; see VaultWriters for what merges).
    public var sig: String?
}

/// AES-256-GCM output: base64 of nonce ‖ ciphertext ‖ tag.
public struct Sealed: Codable, Sendable, Equatable {
    public var box: String
}

/// VK wrapped one way.
public struct KeyWrap: Codable, Sendable, Equatable {
    public enum Kind: String, Codable, Sendable { case secureEnclave, recovery, passphrase }
    public var kind: Kind
    /// secureEnclave: the admin key id of the Mac (its signing key id) and a label.
    public var keyId: String?
    public var deviceName: String?
    /// secureEnclave: the recipient public key and the one-time ephemeral key (X9.63).
    public var recipient: String?
    public var ephemeral: String?
    /// passphrase: PBKDF2 salt and rounds.
    public var salt: String?
    public var rounds: Int?
    public var sealed: Sealed
}

// MARK: - plaintext

/// What an item holds once decrypted.
public struct VaultItem: Codable, Sendable, Equatable, Identifiable {
    /// `system`: a machine without the agent (router, NAS, switch…), known
    /// only to the vault; its connection details, keys and passwords are
    /// items with `machineId` "vault:<its id>". Unknown kinds (from a newer
    /// app) decode as `.unknown` and are skipped, so older apps still open
    /// the vault.
    public enum Kind: String, Codable, Sendable, CaseIterable {
        /// machineSecret: an assignment of a vault value to machines (SPEC
        /// §26): label = secret name; fields: source item, machines, format,
        /// owner, restart, last version, and each machine's pinned key.
        /// awsAccount: an AWS profile (SPEC §18); label = profile name;
        /// fields: auth (sso, accessKey, assumeRole), region, and per auth
        /// startUrl, ssoRegion, sessionName, accountId, accountName,
        /// roleName / accessKeyId (secret: the secret access key) /
        /// sourceProfile, roleArn, externalId. SSO sessions themselves stay
        /// in each Mac's Keychain, never in the vault.
        case connection, sshKey, password, note, system, machineSecret, awsAccount, unknown
        public init(from decoder: any Decoder) throws {
            self = Kind(rawValue: try decoder.singleValueContainer().decode(String.self)) ?? .unknown
        }
    }
    public var id: String
    public var kind: Kind
    /// The machine it belongs to (nil: fleet-wide, e.g. a shared key).
    public var machineId: String?
    public var meta: Meta
    /// Only present after `revealSecret`.
    public var secret: String?

    public struct Meta: Codable, Sendable, Equatable {
        public var label: String
        /// connection: host, port, user, jumpHost; sshKey: type, publicKey,
        /// fingerprint; password: user, kind (sudo, root, keyPassphrase…).
        public var fields: [String: String]
        public init(label: String, fields: [String: String] = [:]) { self.label = label; self.fields = fields }
    }

    public init(id: String = UUID().uuidString.lowercased(), kind: Kind, machineId: String? = nil, meta: Meta, secret: String? = nil) {
        self.id = id; self.kind = kind; self.machineId = machineId; self.meta = meta; self.secret = secret
    }
}

/// The part of an item sealed as "meta" (everything but the secret).
private struct MetaPayload: Codable {
    var kind: VaultItem.Kind
    var machineId: String?
    var meta: VaultItem.Meta
}

// MARK: - the unlocked vault

/// An unlocked vault: holds VK in memory. Throw it away to lock.
public struct UnlockedVault: Sendable {
    public internal(set) var document: VaultDocument
    let key: SymmetricKey

    /// A new, empty vault with a fresh VK (add wraps before saving).
    public static func create(vaultId: String = UUID().uuidString.lowercased()) -> UnlockedVault {
        UnlockedVault(document: VaultDocument(vaultId: vaultId), key: SymmetricKey(size: .bits256))
    }

    init(document: VaultDocument, key: SymmetricKey) {
        self.document = document
        self.key = key
    }

    // MARK: items

    /// Every live item with its meta decrypted (secrets stay sealed). A
    /// record that doesn't decrypt is left out (see `unreadableItems`), so
    /// one damaged or forged record can't hide the rest of the vault.
    public func items() throws -> [VaultItem] { readItems().items }

    /// Ids of live records whose meta doesn't decrypt or decode (tampered,
    /// corrupted, or sealed with another key): show them as damaged.
    public var unreadableItems: [String] { readItems().unreadable }

    func readItems() -> (items: [VaultItem], unreadable: [String]) {
        var items: [VaultItem] = [], unreadable: [String] = []
        for r in document.items where r.deleted != true {
            guard let i = try? item(from: r) else { unreadable.append(r.id); continue }
            if i.kind != .unknown { items.append(i) }
        }
        return (items, unreadable)
    }

    public func item(id: String) throws -> VaultItem? {
        guard let r = document.items.first(where: { $0.id == id && $0.deleted != true }) else { return nil }
        return try item(from: r)
    }

    private func item(from r: VaultRecord) throws -> VaultItem {
        guard let m = r.meta else { throw VaultError.malformed("item \(r.id) has no meta") }
        let p = try JSONDecoder().decode(MetaPayload.self, from: open(m, item: r.id, part: "meta", revision: r.revision))
        return VaultItem(id: r.id, kind: p.kind, machineId: p.machineId, meta: p.meta)
    }

    /// Decrypts an item's secret (the app asks for Touch ID before calling this).
    public func revealSecret(id: String) throws -> String? {
        guard let r = document.items.first(where: { $0.id == id && $0.deleted != true }), let s = r.secret else { return nil }
        return String(decoding: try open(s, item: r.id, part: "secret", revision: r.revision), as: UTF8.self)
    }

    /// Adds or replaces an item. `secret` nil keeps the current secret.
    public mutating func put(_ item: VaultItem, by keyId: String, now: Date = .now) throws {
        let now = VaultRecord.wholeMilliseconds(now)
        let i = document.items.firstIndex { $0.id == item.id }
        let prev = i.map { document.items[$0] }
        let revision = (prev?.revision ?? 0) + 1
        let meta = try JSONEncoder.sorted.encode(MetaPayload(kind: item.kind, machineId: item.machineId, meta: item.meta))
        var secretPlain: Data?
        if let s = item.secret {
            secretPlain = Data(s.utf8)
        } else if let prev, prev.deleted != true, let s = prev.secret {
            secretPlain = try open(s, item: prev.id, part: "secret", revision: prev.revision) // re-seal for the new revision
        }
        let rec = VaultRecord(id: item.id, revision: revision, updatedAt: now, updatedBy: keyId, deleted: nil,
                              meta: try seal(meta, item: item.id, part: "meta", revision: revision),
                              secret: try secretPlain.map { try seal($0, item: item.id, part: "secret", revision: revision) })
        if let i { document.items[i] = rec } else { document.items.append(rec) }
        document.updatedAt = now
    }

    /// Deletes an item: a tombstone one revision higher, sealed under the
    /// vault key (and signed by `signRecords` before saving).
    public mutating func delete(id: String, by keyId: String, now: Date = .now) {
        let now = VaultRecord.wholeMilliseconds(now)
        guard let i = document.items.firstIndex(where: { $0.id == id }) else { return }
        document.items[i] = tombstone(id: id, revision: document.items[i].revision + 1, by: keyId, now: now)
        document.updatedAt = now
    }

    /// A deletion record: `meta` is an empty plaintext sealed as part
    /// "tombstone", so the hub can't forge one. (Sealing an empty box with a
    /// 256-bit key can't fail; if it ever did, the unsealed tombstone would
    /// be refused by every other device, which is the safe side.)
    func tombstone(id: String, revision: Int, by keyId: String, now: Date) -> VaultRecord {
        VaultRecord(id: id, revision: revision, updatedAt: now, updatedBy: keyId, deleted: true,
                    meta: try? seal(Data(), item: id, part: Self.tombstonePart, revision: revision))
    }

    static let tombstonePart = "tombstone"

    /// Merges another copy of the same vault (e.g. the hub's newer version):
    /// per item, the higher revision wins; on a tie, the later write. Without
    /// a verified key set (see `merge(_:writers:)`), every change still has
    /// to be sealed under the vault key: a record that doesn't decrypt, or a
    /// deletion without its sealed tombstone, is refused, and wraps the
    /// device list doesn't vouch for aren't taken (`mergeReport`).
    public mutating func merge(_ other: VaultDocument) throws {
        try mergeReport(other, writers: nil)
    }

    /// The changes from `other` this merge refused or ignored.
    public struct MergeReport: Sendable, Equatable {
        /// Item ids kept as they were here: the change doesn't decrypt, is a
        /// deletion without a sealed and signed tombstone, or wasn't written
        /// by a device whose role may write.
        public var refusedItems: [String] = []
        /// Device key ids whose device-list change was refused (see Holders.swift).
        public var refusedHolders: [String] = []
        /// Key ids of Secure Enclave wraps not taken: the device list doesn't
        /// list them with that key, or lists the device as removed.
        public var ignoredWraps: [String] = []
        public var refused: [String] { refusedItems + refusedHolders }
    }

    /// `merge`, reporting what it refused. `writers` (from the verified key
    /// set): changes must also be signed by a writer (and deletions always,
    /// even in a set of owners only); nil checks only what the vault key
    /// proves.
    @discardableResult
    public mutating func mergeReport(_ other: VaultDocument, writers: VaultWriters?) throws -> MergeReport {
        guard other.vaultId == document.vaultId else { throw VaultError.malformed("a different vault") }
        if other.generation < document.generation {
            throw VaultError.rolledBack("key generation \(other.generation), this copy has \(document.generation)")
        }
        guard other.generation == document.generation else { throw VaultError.keyChanged }
        var report = MergeReport()
        let vaultId = document.vaultId, generation = document.generation

        var byId = Self.newest(document.items, id: \.id)
        for r in other.items {
            if let mine = byId[r.id], (mine.revision, mine.updatedAt) >= (r.revision, r.updatedAt) { continue }
            guard opens(r), writers?.acceptsRecord(r, vaultId: vaultId, generation: generation) ?? true else {
                report.refusedItems.append(r.id)
                continue
            }
            byId[r.id] = r
        }
        document.items = byId.values.sorted { $0.id < $1.id }

        var holders = Self.newest(document.holders ?? [], id: \.keyId)
        for h in other.holders ?? [] {
            if let mine = holders[h.keyId], (mine.revision, mine.updatedAt) >= (h.revision, h.updatedAt) { continue }
            guard holderState(of: h).isAuthentic,
                  writers?.acceptsHolder(h, current: holders[h.keyId], vaultId: vaultId, generation: generation) ?? true else {
                report.refusedHolders.append(h.keyId)
                continue
            }
            holders[h.keyId] = h
        }
        if !holders.isEmpty { document.holders = holders.values.sorted { $0.keyId < $1.keyId } }

        // Once there is a device list, a Secure Enclave wrap is taken only
        // when the list has the device, with this wrap's key, and this copy's
        // wrap isn't to that key already. A wrap of a device with no entry
        // (added by an app from before the list) is taken only for a device
        // this copy has no wrap for, and only while every key in the set is
        // an owner (as unsigned records): it is never re-wrapped to on a key
        // change either way.
        let listed = !(document.holders ?? []).isEmpty
        let legacy = writers?.acceptsUnsigned ?? true
        for w in other.wraps where !document.wraps.contains(w) {
            if listed, w.kind == .secureEnclave {
                let k = w.keyId ?? ""
                let mine = document.wraps.first { $0.kind == .secureEnclave && $0.keyId == k }
                switch holderState(k) {
                case .active(_, let p) where Self.sameKey(w.recipient, p.agreementKey) && !Self.sameKey(mine?.recipient, p.agreementKey): break
                case .none where legacy && mine == nil: break
                default:
                    report.ignoredWraps.append(k)
                    continue
                }
            }
            // Keep one wrap per Secure Enclave key (and one recovery/passphrase).
            document.wraps.removeAll { $0.kind == w.kind && $0.keyId == w.keyId }
            document.wraps.append(w)
        }
        if listed {
            // A removal in the device list takes the wrap away here too.
            let removed = Set(document.wraps.compactMap(\.keyId).filter { holderState($0).isRemoved })
            document.wraps.removeAll { $0.kind == .secureEnclave && removed.contains($0.keyId ?? "") }
        }
        for r in other.requests ?? [] where !(document.requests ?? []).contains(r) {
            document.addRequest(r)
        }
        document.requests = document.openRequests.isEmpty ? nil : document.openRequests
        document.updatedAt = max(document.updatedAt, other.updatedAt)
        return report
    }

    /// One entry per id (a hub can send duplicates): the newest revision.
    static func newest<T: VersionedEntry>(_ list: [T], id: KeyPath<T, String>) -> [String: T] {
        Dictionary(list.map { ($0[keyPath: id], $0) }) { a, b in (a.revision, a.updatedAt) >= (b.revision, b.updatedAt) ? a : b }
    }

    /// Whether a record is what a device holding the vault key wrote: its
    /// meta (and secret) decrypt and decode; a deletion has its sealed tombstone.
    func opens(_ r: VaultRecord) -> Bool {
        guard let m = r.meta else { return false }
        if r.deleted == true {
            return r.secret == nil && (try? open(m, item: r.id, part: Self.tombstonePart, revision: r.revision)) != nil
        }
        guard let plain = try? open(m, item: r.id, part: "meta", revision: r.revision),
              (try? JSONDecoder().decode(MetaPayload.self, from: plain)) != nil else { return false }
        if let s = r.secret, (try? open(s, item: r.id, part: "secret", revision: r.revision)) == nil { return false }
        return true
    }

    /// Restores from an export of the same vault (opened with its recovery
    /// key): items the file has that are deleted or missing here come back,
    /// and items newer in the file replace older ones here; items changed
    /// here since the export keep their newer version. Unlike `merge`, a
    /// deletion doesn't beat the file: restoring is the point. Returns the
    /// ids restored or updated.
    @discardableResult
    public mutating func restore(from file: UnlockedVault, by keyId: String, now: Date = .now) throws -> [String] {
        guard file.document.vaultId == document.vaultId else { throw VaultError.malformed("a different vault") }
        var changed: [String] = []
        for r in file.document.items where r.deleted != true {
            let mine = document.items.first { $0.id == r.id }
            let restore = mine == nil || mine?.deleted == true || (mine!.revision < r.revision)
            // A record that doesn't decrypt can't be restored (file.unreadableItems).
            guard restore, var item = try? file.item(id: r.id) else { continue }
            item.secret = try file.revealSecret(id: r.id)
            // put() bumps past the current revision (tombstone included).
            try put(item, by: keyId, now: now)
            changed.append(r.id)
        }
        return changed
    }

    // MARK: wraps

    /// Wraps VK to an admin Mac's key-agreement key (its own, or another
    /// approved Mac's: the hub only ever relays this ciphertext).
    public mutating func addDeviceWrap(recipient: P256.KeyAgreement.PublicKey, keyId: String, deviceName: String) throws {
        let eph = P256.KeyAgreement.PrivateKey()
        let wk = try Wrapping.deviceKey(shared: eph.sharedSecretFromKeyAgreement(with: recipient), ephemeral: eph.publicKey, recipient: recipient)
        let w = KeyWrap(kind: .secureEnclave, keyId: keyId, deviceName: deviceName,
                        recipient: recipient.x963Representation.base64EncodedString(),
                        ephemeral: eph.publicKey.x963Representation.base64EncodedString(),
                        sealed: try Wrapping.seal(key.raw, with: wk, aad: Wrapping.aad(document.vaultId, .secureEnclave, keyId, generation: document.generation)))
        document.wraps.removeAll { $0.kind == .secureEnclave && $0.keyId == keyId }
        document.wraps.append(w)
    }

    /// Removes a Mac's wrap (a removed admin device).
    public mutating func removeDeviceWrap(keyId: String) {
        document.wraps.removeAll { $0.kind == .secureEnclave && $0.keyId == keyId }
    }

    /// Creates a new recovery key, replacing the previous one. Show it once.
    public mutating func newRecoveryKey() throws -> RecoveryKey {
        let rk = RecoveryKey.generate()
        try setRecoveryKey(rk)
        return rk
    }

    /// Makes `rk` the recovery key (the previous one stops opening the vault).
    public mutating func setRecoveryKey(_ rk: RecoveryKey) throws {
        let w = KeyWrap(kind: .recovery, sealed: try Wrapping.seal(key.raw, with: rk.wrappingKey(vaultId: document.vaultId),
                                                                   aad: Wrapping.aad(document.vaultId, .recovery, nil, generation: document.generation)))
        document.wraps.removeAll { $0.kind == .recovery }
        document.wraps.append(w)
    }

    /// Changes the vault key (e.g. after removing a lost device): a new key,
    /// every item and tombstone re-sealed with it at a higher revision, and
    /// the new key wrapped to `newRecoveryKey` and to the devices that keep
    /// access: only those `changeKeyPlan(keySet:)` lists as kept, from the
    /// agreement keys in their own signed requests (never a wrap's
    /// `recipient`). Every other device must ask for access again. `keySet`
    /// is the key set this device verified (KeySetVerifier), never the hub's
    /// device list; `keyId` must be a writer in it and a listed device. The
    /// passphrase wrap is dropped (set it again with `setPassphrase`), open
    /// requests are kept, records that don't decrypt are left out, and
    /// copies of the previous generation no longer open or merge. Sign the
    /// result (`signRecords`) before saving.
    @discardableResult
    public mutating func changeKey(newRecoveryKey rk: RecoveryKey, by keyId: String, keySet: [AdminKey], now: Date = .now) throws -> VaultKeyChange {
        guard VaultWriters(keySet: keySet).writers[keyId] != nil else {
            throw VaultError.notAllowed("This device's role can't change the vault key.")
        }
        let plan = changeKeyPlan(keySet: keySet)
        guard plan.kept.contains(where: { $0.keyId == keyId }) else {
            throw VaultError.notAllowed("This device isn't in the vault's device list yet: save the vault once, then change the key.")
        }
        let now = VaultRecord.wholeMilliseconds(now)
        var next = UnlockedVault(document: VaultDocument(vaultId: document.vaultId, updatedAt: now), key: SymmetricKey(size: .bits256))
        next.document.keyGeneration = document.generation + 1
        next.document.requests = document.requests
        for r in document.items {
            let revision = r.revision + 1
            guard r.deleted != true else {
                next.document.items.append(next.tombstone(id: r.id, revision: revision, by: keyId, now: now))
                continue
            }
            guard !plan.unreadableItems.contains(r.id) else { continue }
            let meta = try r.meta.map { try open($0, item: r.id, part: "meta", revision: r.revision) }
            let secret = try r.secret.map { try open($0, item: r.id, part: "secret", revision: r.revision) }
            next.document.items.append(VaultRecord(
                id: r.id, revision: revision, updatedAt: now, updatedBy: keyId, deleted: nil,
                meta: try meta.map { try next.seal($0, item: r.id, part: "meta", revision: revision) },
                secret: try secret.map { try next.seal($0, item: r.id, part: "secret", revision: revision) }))
        }
        for d in plan.kept {
            guard case .active(let h, let p) = holderState(d.keyId), let recipient = p.agreementPublicKey else { continue }
            try next.writeHolder(keyId: d.keyId, payload: p, revision: h.revision + 1, by: keyId, now: now)
            try next.addDeviceWrap(recipient: recipient, keyId: d.keyId, deviceName: p.deviceName)
        }
        try next.setRecoveryKey(rk)
        next.document.updatedAt = now
        self = next
        return plan
    }

    /// Sets (or, with nil, removes) the optional recovery passphrase.
    public mutating func setPassphrase(_ passphrase: String?, rounds: Int = Wrapping.passphraseRounds) throws {
        document.wraps.removeAll { $0.kind == .passphrase }
        guard let passphrase else { return }
        let salt = Wrapping.random(16)
        let wk = try Wrapping.passphraseKey(passphrase, salt: salt, rounds: rounds)
        document.wraps.append(KeyWrap(kind: .passphrase, salt: salt.base64EncodedString(), rounds: rounds,
                                      sealed: try Wrapping.seal(key.raw, with: wk, aad: Wrapping.aad(document.vaultId, .passphrase, nil, generation: document.generation))))
    }

    // MARK: unlock

    /// Unlocks with this Mac's key-agreement key (Touch ID happens inside `agree`).
    public static func unlock(_ doc: VaultDocument, keyId: String,
                              agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret) throws -> UnlockedVault {
        guard let w = doc.wraps.first(where: { $0.kind == .secureEnclave && $0.keyId == keyId }),
              let r = w.recipient.flatMap({ Data(base64Encoded: $0) }), let e = w.ephemeral.flatMap({ Data(base64Encoded: $0) }) else {
            throw VaultError.noUsableWrap
        }
        let recipient = try P256.KeyAgreement.PublicKey(x963Representation: r)
        let eph = try P256.KeyAgreement.PublicKey(x963Representation: e)
        let wk = try Wrapping.deviceKey(shared: agree(eph), ephemeral: eph, recipient: recipient)
        return try open(doc, w, wk)
    }

    public static func unlock(_ doc: VaultDocument, recoveryKey: RecoveryKey) throws -> UnlockedVault {
        guard let w = doc.wraps.first(where: { $0.kind == .recovery }) else { throw VaultError.noUsableWrap }
        return try open(doc, w, recoveryKey.wrappingKey(vaultId: doc.vaultId))
    }

    public static func unlock(_ doc: VaultDocument, passphrase: String) throws -> UnlockedVault {
        guard let w = doc.wraps.first(where: { $0.kind == .passphrase }),
              let salt = w.salt.flatMap({ Data(base64Encoded: $0) }), let rounds = w.rounds else { throw VaultError.noUsableWrap }
        return try open(doc, w, Wrapping.passphraseKey(passphrase, salt: salt, rounds: rounds))
    }

    private static func open(_ doc: VaultDocument, _ w: KeyWrap, _ wk: SymmetricKey) throws -> UnlockedVault {
        guard doc.format == VaultDocument.format else { throw VaultError.malformed("format \(doc.format)") }
        guard let raw = try? Wrapping.open(w.sealed, with: wk, aad: Wrapping.aad(doc.vaultId, w.kind, w.kind == .secureEnclave ? w.keyId : nil, generation: doc.generation)),
              raw.count == 32 else { throw VaultError.wrongKey }
        var v = UnlockedVault(document: doc, key: SymmetricKey(data: raw))
        v.dropDuplicates()
        return v
    }

    /// One record per item id and one entry per device. Only a hub would
    /// send duplicates; of each, keep the newest that opens (then the newest),
    /// so a forged copy at a higher revision can't hide the real one.
    mutating func dropDuplicates() {
        func pick<T: VersionedEntry>(_ list: [T], _ id: (T) -> String, _ ok: (T) -> Bool) -> [T] {
            var order: [String] = [], groups: [String: [T]] = [:]
            for e in list {
                if groups[id(e)] == nil { order.append(id(e)) }
                groups[id(e), default: []].append(e)
            }
            guard order.count < list.count else { return list }
            let older = { (a: T, b: T) in (a.revision, a.updatedAt) < (b.revision, b.updatedAt) }
            return order.compactMap { k in groups[k]!.filter(ok).max(by: older) ?? groups[k]!.max(by: older) }
        }
        document.items = pick(document.items, \.id) { opens($0) }
        if let h = document.holders { document.holders = pick(h, \.keyId) { holderState(of: $0).isAuthentic } }
    }

    // MARK: item crypto

    func aad(_ item: String, _ part: String, _ revision: Int) -> Data {
        let g = document.generation
        return Data(("paddock.vault.item.v1|\(document.vaultId)|\(item)|\(part)|\(revision)" + (g > 0 ? "|g\(g)" : "")).utf8)
    }

    func seal(_ plain: Data, item: String, part: String, revision: Int) throws -> Sealed {
        try Wrapping.seal(plain, with: key, aad: aad(item, part, revision))
    }

    func open(_ s: Sealed, item: String, part: String, revision: Int) throws -> Data {
        do { return try Wrapping.open(s, with: key, aad: aad(item, part, revision)) } catch {
            throw VaultError.malformed("item \(item) doesn't decrypt (tampered or corrupted)")
        }
    }
}

// MARK: - recovery key

/// 256 random bits, written as 13 groups of 4 Crockford base32 characters
/// (52 characters; no I, L, O, U). Typing is forgiving: case, spaces, dashes
/// and look-alikes (O→0, I/L→1) don't matter.
public struct RecoveryKey: Sendable, Equatable {
    public let bytes: Data
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public static func generate() -> RecoveryKey { RecoveryKey(bytes: Wrapping.random(32)) }

    init(bytes: Data) { self.bytes = bytes }

    /// "ABCD-EFGH-…" (13 groups).
    public var text: String {
        var bits = 0, value = 0, out: [Character] = []
        for b in bytes {
            value = (value << 8) | Int(b); bits += 8
            while bits >= 5 { bits -= 5; out.append(Self.alphabet[(value >> bits) & 31]) }
        }
        if bits > 0 { out.append(Self.alphabet[(value << (5 - bits)) & 31]) }
        return stride(from: 0, to: out.count, by: 4).map { String(out[$0..<min($0 + 4, out.count)]) }.joined(separator: "-")
    }

    public var groups: [String] { text.split(separator: "-").map(String.init) }

    public init(text: String) throws {
        let clean = text.uppercased().compactMap { c -> Character? in
            switch c {
            case "-", " ", "\n", "\t": nil
            case "O": "0"
            case "I", "L": "1"
            case "U": "V"
            default: c
            }
        }
        guard clean.count == 52 else { throw VaultError.badRecoveryKey }
        var bits = 0, value = 0
        var out = Data()
        for c in clean {
            guard let v = Self.alphabet.firstIndex(of: c) else { throw VaultError.badRecoveryKey }
            value = (value << 5) | v; bits += 5
            if bits >= 8 { bits -= 8; out.append(UInt8((value >> bits) & 0xff)) }
            value &= (1 << bits) - 1
        }
        guard out.count == 32, bits == 4, value == 0 else { throw VaultError.badRecoveryKey }
        self.bytes = out
    }

    func wrappingKey(vaultId: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), salt: Data(vaultId.utf8),
                               info: Data("paddock.vault.recovery.v1".utf8), outputByteCount: 32)
    }
}

// MARK: - primitives

public enum Wrapping {
    public static let passphraseRounds = 600_000

    static func random(_ n: Int) -> Data {
        var b = [UInt8](repeating: 0, count: n)
        precondition(SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess)
        return Data(b)
    }

    /// Generation 0 keeps the original binding, so existing vaults open unchanged.
    static func aad(_ vaultId: String, _ kind: KeyWrap.Kind, _ keyId: String?, generation: Int = 0) -> Data {
        Data(("paddock.vault.wrap.v1|\(vaultId)|\(kind.rawValue)|\(keyId ?? "")" + (generation > 0 ? "|g\(generation)" : "")).utf8)
    }

    static func deviceKey(shared: SharedSecret, ephemeral: P256.KeyAgreement.PublicKey, recipient: P256.KeyAgreement.PublicKey) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeral.x963Representation + recipient.x963Representation,
                                       sharedInfo: Data("paddock.vault.device.v1".utf8), outputByteCount: 32)
    }

    static func passphraseKey(_ passphrase: String, salt: Data, rounds: Int) throws -> SymmetricKey {
        guard rounds >= 100_000 else { throw VaultError.malformed("too few PBKDF2 rounds") }
        var out = [UInt8](repeating: 0, count: 32)
        let pw = Array(passphrase.utf8)
        let status = salt.withUnsafeBytes { s in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw.map { CChar(bitPattern: $0) }, pw.count,
                                 s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(rounds), &out, out.count)
        }
        guard status == kCCSuccess else { throw VaultError.malformed("PBKDF2 failed") }
        return SymmetricKey(data: out)
    }

    /// `nonce` only for fixtures: a random one otherwise.
    static func seal(_ plain: Data, with key: SymmetricKey, aad: Data, nonce: AES.GCM.Nonce? = nil) throws -> Sealed {
        let box = try AES.GCM.seal(plain, using: key, nonce: nonce ?? AES.GCM.Nonce(), authenticating: aad)
        guard let combined = box.combined else { throw VaultError.malformed("seal") }
        return Sealed(box: combined.base64EncodedString())
    }

    static func open(_ s: Sealed, with key: SymmetricKey, aad: Data) throws -> Data {
        guard let d = Data(base64Encoded: s.box) else { throw VaultError.malformed("base64") }
        return try AES.GCM.open(AES.GCM.SealedBox(combined: d), using: key, authenticating: aad)
    }
}

extension SymmetricKey {
    var raw: Data { withUnsafeBytes { Data($0) } }
}

extension JSONEncoder {
    static var sorted: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }

    /// Sorted keys, "/" not escaped: what the device list seals.
    static var canonical: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }
}

/// Something merged per id by revision, then time.
protocol VersionedEntry {
    var revision: Int { get }
    var updatedAt: Date { get }
}

extension VaultRecord: VersionedEntry {}
