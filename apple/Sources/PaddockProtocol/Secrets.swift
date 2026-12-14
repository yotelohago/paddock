import Foundation

// Machine secrets (SPEC §26): protocol types shared with the hub and agent.
// See secretPayload.schema.json for the encryption details.

public enum SecretKEM {
    public static let xwing = "xwing"
    public static let x25519 = "x25519"
}

/// One of an agent's public keys for machine secrets.
public struct SecretKey: Codable, Sendable, Hashable {
    public var kem: String
    /// base64 of the serialized HPKE public key.
    public var key: String
    public init(kem: String, key: String) { self.kem = kem; self.key = key }
}

public struct SecretTarget: Codable, Sendable, Hashable {
    public var machineId: String
    public var kem: String?
    /// base64 SHA-256 of the ciphertext bytes.
    public var digest: String?
    public init(machineId: String, kem: String? = nil, digest: String? = nil) {
        self.machineId = machineId; self.kem = kem; self.digest = digest
    }
}

/// What an admin signs. `remove`: a signed tombstone.
public struct SecretPayload: Codable, Sendable, Hashable {
    public static let type = "paddock.secret.v1"
    public var t: String = SecretPayload.type
    public var hubId: String
    public var name: String
    public var version: Int64
    public var issuedAt: Date
    public var remove: Bool?
    public var format: String?
    public var envName: String?
    public var owner: String?
    public var restart: String?
    public var targets: [SecretTarget]

    public init(hubId: String, name: String, version: Int64, issuedAt: Date, remove: Bool? = nil, format: String? = nil,
                envName: String? = nil, owner: String? = nil, restart: String? = nil, targets: [SecretTarget]) {
        self.hubId = hubId; self.name = name; self.version = version; self.issuedAt = issuedAt; self.remove = remove
        self.format = format; self.envName = envName; self.owner = owner; self.restart = restart; self.targets = targets
    }

    /// The HPKE info string binding a ciphertext to hub, machine, name and version.
    public static func info(hubId: String, machineId: String, name: String, version: Int64) -> Data {
        Data("\(SecretPayload.type)\n\(hubId)\n\(machineId)\n\(name)\n\(version)".utf8)
    }

    /// Names the agent accepts: a file name, nothing that leaves the folder.
    public static func validName(_ s: String) -> Bool {
        s.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"#, options: .regularExpression) != nil
    }
    public static func validEnvName(_ s: String) -> Bool {
        s.range(of: #"^[A-Za-z_][A-Za-z0-9_]{0,63}$"#, options: .regularExpression) != nil
    }
}

/// What the agent reports per secret (never the value).
public struct SecretStatus: Codable, Sendable, Hashable {
    public var name: String
    public var version: Int64
    public var path: String?
    public var removed: Bool?
    public var appliedAt: Date
    public var error: String?
}

/// One (machine, name) as the hub holds it.
public struct SecretAssignment: Codable, Sendable, Hashable, Identifiable {
    public var machineId: String
    public var name: String
    public var version: Int64
    public var removed: Bool?
    public var format: String?
    public var envName: String?
    public var owner: String?
    public var restart: String?
    public var actor: String
    public var updatedAt: Date
    public var status: SecretStatus?
    public var id: String { machineId + "/" + name }

    /// Delivered: the machine reports this version without an error.
    public var inPlace: Bool { status?.version == version && (status?.error ?? "").isEmpty }
}

public struct SecretsRequest: Codable, Sendable {
    public var bundle: Signed
    public var ciphertexts: [String: String]?
    public init(bundle: Signed, ciphertexts: [String: String]?) { self.bundle = bundle; self.ciphertexts = ciphertexts }
}

public struct SecretsResponse: Codable, Sendable {
    public var assignments: [SecretAssignment]
    public var stale: [String]
}

/// hub → agent: the machine secrets held for the machine.
public struct SecretsMessage: Codable, Sendable, Hashable {
    public struct Delivery: Codable, Sendable, Hashable {
        public var bundle: Signed
        public var ciphertext: String?
    }
    public var deliveries: [Delivery]
}
