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
    /// SPEC §34.4: the groups of machines grants refer to. nil (absent) and
    /// empty differ: once a set has had groups, write them, empty if need be
    /// (`next`); the hub refuses a set that drops them.
    public var groups: [AccessGroup]?

    public init(hubId: String, version: Int, keys: [AdminKey], issuedAt: Date, groups: [AccessGroup]? = nil) {
        self.t = Self.type; self.hubId = hubId; self.version = version; self.keys = keys; self.issuedAt = issuedAt; self.groups = groups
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
    /// Approved devices: the role in the latest signed key set, as the hub
    /// reports it (informational: verify `AdminDevices.keySet` for anything
    /// that matters). Older hubs leave it out (= owner).
    public var role: String?
    /// Pending devices: the hub's verification code for this key (SPEC
    /// §34.2). Informational: show `VerificationCode.of` computed from
    /// `publicKey` instead, so a hub can't pair a swapped key with the real code.
    public var verificationCode: String?
    /// Pending devices: the role its pairing code was made for (a hint for
    /// the approver's picker, never a grant).
    public var roleHint: String?

    public var id: String { keyId }
    public var isApproved: Bool { status == "approved" }
    public var isPending: Bool { status == "pending" }
    public var adminKey: AdminKey { AdminKey(keyId: keyId, publicKey: publicKey, deviceName: deviceName, role: role == AdminRole.owner ? nil : role) }

    public init(keyId: String, publicKey: String, deviceName: String, status: String, createdAt: Date, revokedAt: Date? = nil, role: String? = nil,
                verificationCode: String? = nil, roleHint: String? = nil) {
        self.keyId = keyId; self.publicKey = publicKey; self.deviceName = deviceName; self.status = status
        self.createdAt = createdAt; self.revokedAt = revokedAt; self.role = role
        self.verificationCode = verificationCode; self.roleHint = roleHint
    }
}

/// GET /api/v1/admin-devices and the adminDevices.changed event.
public struct AdminDevices: Codable, Sendable, Hashable {
    public var keySetVersion: Int
    public var devices: [AdminDevice]
    /// The latest signed key set (absent at version 0, and from older hubs).
    public var keySet: Signed?

    public init(keySetVersion: Int, devices: [AdminDevice], keySet: Signed? = nil) {
        self.keySetVersion = keySetVersion; self.devices = devices; self.keySet = keySet
    }

    public var approved: [AdminDevice] { devices.filter(\.isApproved) }

    /// The next key set with `device` approved (added) or removed. Every
    /// other key keeps its role. `role` nil approves as owner (as before roles).
    public func keySet(hubId: String, approving keyId: String, role: String? = nil, now: Date = .now) -> KeySetPayload? {
        guard var d = devices.first(where: { $0.keyId == keyId && $0.isPending }) else { return nil }
        d.role = role
        return KeySetPayload(hubId: hubId, version: keySetVersion + 1, keys: approved.map(\.adminKey) + [d.adminKey], issuedAt: now)
    }

    /// Nil if it would leave no device, or no owner.
    public func keySet(hubId: String, removing keyId: String, now: Date = .now) -> KeySetPayload? {
        let keep = approved.filter { $0.keyId != keyId }
        guard !keep.isEmpty, keep.count < approved.count,
              keep.contains(where: { AdminRole.effective($0.role) == AdminRole.owner }) else { return nil }
        return KeySetPayload(hubId: hubId, version: keySetVersion + 1, keys: keep.map(\.adminKey), issuedAt: now)
    }

    /// The next key set with one approved device's role changed (SPEC
    /// §34.2; owner only). Nil if it isn't approved, or no owner would remain.
    public func keySet(hubId: String, settingRole role: String, of keyId: String, now: Date = .now) -> KeySetPayload? {
        guard approved.contains(where: { $0.keyId == keyId }), AdminRole.isKnown(role) else { return nil }
        let keys = approved.map { d -> AdminKey in
            var k = d.adminKey
            // Say "owner" explicitly when promoting a key that had a role.
            if d.keyId == keyId { k.role = role }
            return k
        }
        guard keys.contains(where: { AdminRole.effective($0.role) == AdminRole.owner }) else { return nil }
        return KeySetPayload(hubId: hubId, version: keySetVersion + 1, keys: keys, issuedAt: now)
    }
}
