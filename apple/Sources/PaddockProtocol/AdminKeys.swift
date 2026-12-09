import Foundation

// Admin key set (SPEC §4.1, §10): approving or removing an admin Mac is a new
// numbered list of trusted keys, signed with Touch ID by an approved Mac.

public struct KeySetPayload: Codable, Sendable, Hashable {
    public static let type = "paddock.keyset.v1"
    public var t: String
    public var hubId: String
    public var version: Int
    public var keys: [AdminKey]
    public var issuedAt: Date

    public init(hubId: String, version: Int, keys: [AdminKey], issuedAt: Date) {
        self.t = Self.type; self.hubId = hubId; self.version = version; self.keys = keys; self.issuedAt = issuedAt
    }
}

/// adminKeys (hub -> agent).
public struct AdminKeysUpdate: Codable, Sendable, Hashable {
    public var keySet: Signed
}

public struct AdminDevice: Codable, Sendable, Hashable, Identifiable {
    public var keyId: String
    public var publicKey: String
    public var deviceName: String
    /// approved | pending | revoked
    public var status: String
    public var createdAt: Date
    public var revokedAt: Date?

    public var id: String { keyId }
    public var isApproved: Bool { status == "approved" }
    public var isPending: Bool { status == "pending" }
    public var adminKey: AdminKey { AdminKey(keyId: keyId, publicKey: publicKey, deviceName: deviceName) }

    public init(keyId: String, publicKey: String, deviceName: String, status: String, createdAt: Date, revokedAt: Date? = nil) {
        self.keyId = keyId; self.publicKey = publicKey; self.deviceName = deviceName; self.status = status
        self.createdAt = createdAt; self.revokedAt = revokedAt
    }
}

/// GET /api/v1/admin-devices and the adminDevices.changed event.
public struct AdminDevices: Codable, Sendable, Hashable {
    public var keySetVersion: Int
    public var devices: [AdminDevice]

    public init(keySetVersion: Int, devices: [AdminDevice]) { self.keySetVersion = keySetVersion; self.devices = devices }

    public var approved: [AdminDevice] { devices.filter(\.isApproved) }

    /// The next key set with `device` approved (added) or removed.
    public func keySet(hubId: String, approving keyId: String, now: Date = .now) -> KeySetPayload? {
        guard let d = devices.first(where: { $0.keyId == keyId && $0.isPending }) else { return nil }
        return KeySetPayload(hubId: hubId, version: keySetVersion + 1, keys: approved.map(\.adminKey) + [d.adminKey], issuedAt: now)
    }

    public func keySet(hubId: String, removing keyId: String, now: Date = .now) -> KeySetPayload? {
        let keep = approved.filter { $0.keyId != keyId }
        guard !keep.isEmpty, keep.count < approved.count else { return nil }
        return KeySetPayload(hubId: hubId, version: keySetVersion + 1, keys: keep.map(\.adminKey), issuedAt: now)
    }
}
