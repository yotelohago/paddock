import Foundation

// Rollback protection (SPEC §17; docs/vault.md, "Rollback"). The hub can
// serve any copy of the vault it ever stored. An older key generation still
// opens on a device whose old wrap is in it, and whatever that device saves
// is readable to everyone who had the old key, a lost device included; an
// older revision of an item brings back an old password or a deleted key,
// and an older device-list entry brings back a removed device. AES-GCM can't
// tell: each old copy is genuine. Only a device's memory of what it saw can,
// so each device keeps the highest vault id, key generation and revisions it
// has seen, and refuses anything lower. Fixture:
// protocol/fixtures/vault/rollback.json.

/// The newest state of a vault this device has seen.
public struct VaultHighWater: Codable, Sendable, Equatable {
    public private(set) var vaultId: String
    public private(set) var keyGeneration: Int
    /// Item id → the highest revision seen in `keyGeneration`.
    public private(set) var items: [String: Int]
    /// Device key id → the highest device-list revision seen in `keyGeneration`.
    public private(set) var holders: [String: Int]

    /// The marks of a document (a vault this device sees for the first time).
    public init(_ doc: VaultDocument) {
        vaultId = doc.vaultId
        keyGeneration = doc.generation
        items = [:]
        holders = [:]
        record(doc)
    }

    /// Refuses `doc` if it is older than what this device has seen: another
    /// vault (the hub replaced it: forget the old one only when the person
    /// sets up a new vault), an older key generation, or, in the same
    /// generation, an older revision of an item or device entry. A newer
    /// generation starts over (every revision is new). Entries missing from
    /// `doc` aren't checked: a restricted copy has no items, and an app from
    /// before the device list leaves it out.
    public func check(_ doc: VaultDocument) throws {
        guard doc.vaultId == vaultId else {
            throw VaultError.rolledBack("a different vault than the one this device has seen")
        }
        guard doc.generation >= keyGeneration else {
            throw VaultError.rolledBack("key generation \(doc.generation), this device has seen \(keyGeneration)")
        }
        guard doc.generation == keyGeneration else { return }
        for r in doc.items {
            if let seen = items[r.id], r.revision < seen {
                throw VaultError.rolledBack("item \(r.id.prefix(8)) at revision \(r.revision), this device has seen \(seen)")
            }
        }
        for h in doc.holders ?? [] {
            if let seen = holders[h.keyId], h.revision < seen {
                throw VaultError.rolledBack("device \(h.keyId.prefix(8)) at revision \(h.revision), this device has seen \(seen)")
            }
        }
    }

    /// Raises the marks to `doc`. Record only copies the hub stored (one
    /// fetched and checked, or one this device saved successfully), never a
    /// local copy with unsaved changes, or the hub's next copy would look
    /// older. Lower marks and other vaults are ignored.
    public mutating func record(_ doc: VaultDocument) {
        guard doc.vaultId == vaultId, doc.generation >= keyGeneration else { return }
        if doc.generation > keyGeneration {
            keyGeneration = doc.generation
            items = [:]
            holders = [:]
        }
        for r in doc.items { items[r.id] = max(items[r.id] ?? 0, r.revision) }
        for h in doc.holders ?? [] { holders[h.keyId] = max(holders[h.keyId] ?? 0, h.revision) }
    }
}

/// VaultHighWater kept in a file (one per hub; not secret: ids and numbers).
/// Check every copy fetched from the hub before opening or merging it, and
/// record it once it is accepted, and every copy saved.
public struct VaultHighWaterFile: Sendable {
    public let url: URL

    public init(url: URL) { self.url = url }

    /// nil: this device hasn't recorded a vault here yet.
    public func load() throws -> VaultHighWater? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try JSONDecoder().decode(VaultHighWater.self, from: Data(contentsOf: url))
    }

    /// `VaultHighWater.check`; a first copy is always accepted.
    public func check(_ doc: VaultDocument) throws {
        try load()?.check(doc)
    }

    /// Raises the marks to `doc` and saves them (a first copy starts them).
    public func record(_ doc: VaultDocument) throws {
        var hw = try load() ?? VaultHighWater(doc)
        hw.record(doc)
        try save(hw)
    }

    /// Only when the person sets up a new vault, or removes the hub: never
    /// because the hub says there is no vault.
    public func forget() throws {
        if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
    }

    private func save(_ hw: VaultHighWater) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder.canonical.encode(hw).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
