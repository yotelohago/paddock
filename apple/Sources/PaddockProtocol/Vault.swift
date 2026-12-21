import Foundation

/// The vault.changed event (hub → admin): the vault was saved; fetch it
/// again. Nothing secret: the document itself is never in an event.
public struct VaultChanged: Codable, Sendable, Hashable {
    /// The hub's revision of the stored document.
    public var revision: Int
    public var updatedAt: Date
    /// Admin key id of the device that saved it, when known.
    public var updatedBy: String?
    /// Devices asking for access that don't have it yet.
    public var requests: Int

    public init(revision: Int, updatedAt: Date, updatedBy: String? = nil, requests: Int = 0) {
        self.revision = revision; self.updatedAt = updatedAt; self.updatedBy = updatedBy; self.requests = requests
    }
}

/// GET /api/v1/vault: the stored document (ciphertext; decoded by
/// PaddockVault) and its revision. `restricted`: this device has no access,
/// so the hub left the items out; it can only ask for access or open the
/// vault with the recovery key, and must never merge or save from this copy
/// otherwise.
public struct VaultFile: Codable, Sendable, Hashable {
    public var revision: Int
    public var document: JSONValue
    public var restricted: Bool?
}
