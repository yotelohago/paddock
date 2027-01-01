import Foundation

// Signed commands, pairing, audit and settings (SPEC §4.1, §4.5, §10).

/// A batch or cancel payload signed by an admin key. `payload` is base64 of the
/// exact signed bytes; `signature` is DER ECDSA P-256/SHA-256 over them.
public struct Signed: Codable, Sendable, Hashable {
    public var payload: String
    public var keyId: String
    public var signature: String
    public init(payload: String, keyId: String, signature: String) {
        self.payload = payload; self.keyId = keyId; self.signature = signature
    }
}

public struct Target: Codable, Sendable, Hashable {
    public var machineId: String
    public var commandId: String
    public init(machineId: String, commandId: String) { self.machineId = machineId; self.commandId = commandId }
}

/// A command's kind. Decoding never fails: a kind this version doesn't know
/// (a newer hub or agent) decodes as `.unknown(name)`, so one new kind can't
/// break a list that contains it. `init?(rawValue:)` still accepts only the
/// known kinds (for parsing input); `init(wire:)` takes anything.
public enum CommandKind: Sendable, Hashable, CaseIterable, RawRepresentable, Codable {
    case shell, refreshInventory, checkUpdates, installUpdates, reboot, shutdown, lockScreen, limaCtl, setConfig, resetConfig, installSSHKey, killProcess, updateAgent, container, wakeOnLan, noSleep, powerSettings
    /// A kind this version doesn't know (never sent by this version).
    case unknown(String)

    /// The known kinds.
    public static let allCases: [CommandKind] = [.shell, .refreshInventory, .checkUpdates, .installUpdates, .reboot, .shutdown, .lockScreen, .limaCtl,
                                                 .setConfig, .resetConfig, .installSSHKey, .killProcess, .updateAgent, .container, .wakeOnLan,
                                                 .noSleep, .powerSettings]
    private static let byName: [String: CommandKind] = Dictionary(uniqueKeysWithValues: allCases.map { ($0.rawValue, $0) })

    /// Known kinds only.
    public init?(rawValue: String) {
        guard let k = Self.byName[rawValue] else { return nil }
        self = k
    }

    /// Any kind: unknown names become `.unknown`.
    public init(wire: String) { self = Self.byName[wire] ?? .unknown(wire) }

    public var rawValue: String {
        switch self {
        case .shell: "shell"
        case .refreshInventory: "refreshInventory"
        case .checkUpdates: "checkUpdates"
        case .installUpdates: "installUpdates"
        case .reboot: "reboot"
        case .shutdown: "shutdown"
        case .lockScreen: "lockScreen"
        case .limaCtl: "limaCtl"
        case .setConfig: "setConfig"
        case .resetConfig: "resetConfig"
        case .installSSHKey: "installSSHKey"
        case .killProcess: "killProcess"
        case .updateAgent: "updateAgent"
        case .container: "container"
        case .wakeOnLan: "wakeOnLan"
        case .noSleep: "noSleep"
        case .powerSettings: "powerSettings"
        case .unknown(let name): name
        }
    }

    public var isKnown: Bool { if case .unknown = self { false } else { true } }

    public init(from decoder: Decoder) throws {
        self.init(wire: try decoder.singleValueContainer().decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(rawValue)
    }
}

public struct BatchPayload: Codable, Sendable, Hashable {
    public static let type = "paddock.batch.v1"
    public var t: String
    public var batchId: String
    public var hubId: String
    public var targets: [Target]
    public var kind: CommandKind
    public var args: [String: JSONValue]
    public var runAs: String
    public var timeoutSec: Int
    public var issuedAt: Date
    public var expiresAt: Date

    public init(batchId: String, hubId: String, targets: [Target], kind: CommandKind, args: [String: JSONValue],
                runAs: String, timeoutSec: Int, issuedAt: Date, expiresAt: Date) {
        self.t = Self.type; self.batchId = batchId; self.hubId = hubId; self.targets = targets; self.kind = kind
        self.args = args; self.runAs = runAs; self.timeoutSec = timeoutSec; self.issuedAt = issuedAt; self.expiresAt = expiresAt
    }
}

public struct CancelPayload: Codable, Sendable, Hashable {
    public static let type = "paddock.cancel.v1"
    public var t: String
    public var hubId: String
    public var commandId: String
    public var issuedAt: Date
    public var expiresAt: Date
    public init(hubId: String, commandId: String, issuedAt: Date, expiresAt: Date) {
        self.t = Self.type; self.hubId = hubId; self.commandId = commandId; self.issuedAt = issuedAt; self.expiresAt = expiresAt
    }
}

/// What an owner's device signs to export a hub backup (POST
/// /api/v1/hub/backup). The backup holds the hub's TLS key and every
/// third-party secret, so the hub takes it only from an owner, signed by
/// that owner's own key: a fresh `requestId` each time, valid at most 10
/// minutes, bound to the passphrase by `passphraseSHA256`
/// (`BackupSigning.passphraseDigest`).
public struct BackupPayload: Codable, Sendable, Hashable {
    public static let type = "paddock.backup.v1"
    public var t: String
    public var hubId: String
    public var requestId: String
    public var issuedAt: Date
    public var expiresAt: Date
    public var passphraseSHA256: String
    public init(hubId: String, requestId: String, issuedAt: Date, expiresAt: Date, passphraseSHA256: String) {
        self.t = Self.type; self.hubId = hubId; self.requestId = requestId; self.issuedAt = issuedAt
        self.expiresAt = expiresAt; self.passphraseSHA256 = passphraseSHA256
    }
}

/// Body of POST /api/v1/hub/backup.
public struct BackupRequest: Codable, Sendable, Hashable {
    public var passphrase: String
    /// A `BackupPayload` signed by this device's admin key.
    public var request: Signed
    public init(passphrase: String, request: Signed) { self.passphrase = passphrase; self.request = request }
}

public struct AdminKey: Codable, Sendable, Hashable {
    public var keyId: String
    /// base64 of the 65-byte uncompressed X9.63 P-256 point.
    public var publicKey: String
    public var deviceName: String?
    /// SPEC §34.2: owner | admin | operator | viewer | vaultReader; nil = owner.
    /// Only a signed key set gives it power (see Roles.swift).
    public var role: String?
    /// SPEC §34.4: the key's grants when customised beyond its role's preset
    /// (nil: the preset). Only a signed key set gives it power (Access.swift).
    public var access: [AccessGrant]?

    public init(keyId: String, publicKey: String, deviceName: String? = nil, role: String? = nil, access: [AccessGrant]? = nil) {
        self.keyId = keyId; self.publicKey = publicKey; self.deviceName = deviceName; self.role = role; self.access = access
    }
}

public struct PairRequest: Codable, Sendable, Hashable {
    public var code: String
    public var adminPublicKey: String
    public var deviceName: String
    /// Proof that this device holds the key (SPEC §4.1): base64 DER ECDSA
    /// P-256 / SHA-256 signature over `PairRequest.proofMessage(code:)`
    /// (`CommandSigning.pairProof`). Optional for a new key; the hub refuses
    /// (409) to pair a key it already has again without it.
    public var proof: String?
    public init(code: String, adminPublicKey: String, deviceName: String, proof: String? = nil) {
        self.code = code; self.adminPublicKey = adminPublicKey; self.deviceName = deviceName; self.proof = proof
    }

    /// What `proof` signs: "paddock.pair.v1\n" + the code exactly as sent.
    public static func proofMessage(code: String) -> Data { Data("paddock.pair.v1\n\(code)".utf8) }
}

public struct PairResponse: Codable, Sendable, Hashable {
    public var adminToken: String
    public var adminKeyId: String
    public var hubId: String
    public var approved: Bool
    /// The pairing code's role hint (pending devices; SPEC §34.2). A hint only.
    public var roleHint: String?

    public init(adminToken: String, adminKeyId: String, hubId: String, approved: Bool, roleHint: String? = nil) {
        self.adminToken = adminToken; self.adminKeyId = adminKeyId; self.hubId = hubId; self.approved = approved; self.roleHint = roleHint
    }
}

/// POST /api/v1/admin-devices/pairing-code (an owner's device; SPEC §34.2).
public struct PairingCodeRequest: Codable, Sendable, Hashable {
    /// A role hint shown on the device that pairs with the code and
    /// preselected when approving it. Never a grant.
    public var role: String?
    public init(role: String? = nil) { self.role = role }
}

/// Its answer: the one-time code (shown once) and when it expires.
public struct PairingCode: Codable, Sendable, Hashable {
    public var code: String
    public var expiresAt: Date
    public var role: String?
    public init(code: String, expiresAt: Date, role: String? = nil) { self.code = code; self.expiresAt = expiresAt; self.role = role }
}

public struct CommandRecord: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var batchId: String
    public var machineId: String
    public var kind: String
    public var args: [String: JSONValue]
    public var runAs: String
    public var timeoutSec: Int
    public var status: CommandStatus
    public var exitCode: Int?
    public var error: String?
    public var actor: String
    public var createdAt: Date
    public var acceptedAt: Date?
    public var finishedAt: Date?
    public var durationMs: Int64?
    public var stdoutTruncated: Bool
    public var stderrTruncated: Bool
}

public struct CommandDetail: Codable, Sendable, Hashable {
    public var command: CommandRecord
    public var stdout: String
    public var stderr: String
}

public struct CommandsRequest: Codable, Sendable, Hashable {
    public var batch: Signed
    public var queueIfOffline: Bool?
    /// The batch carries out this MCP proposal; it must match it exactly.
    public var proposalId: String?
    public init(batch: Signed, queueIfOffline: Bool, proposalId: String? = nil) {
        self.batch = batch; self.queueIfOffline = queueIfOffline; self.proposalId = proposalId
    }
}

public struct CommandsResponse: Codable, Sendable, Hashable {
    public var batchId: String
    public var commands: [CommandRecord]
}

public struct AuditEntry: Codable, Sendable, Hashable, Identifiable {
    public var id: Int64
    public var at: Date
    public var actor: String
    public var action: String
    public var targets: [String]
    public var kind: String?
    public var args: [String: JSONValue]?
    public var summary: String?
}

public struct CommandOutputEvent: Codable, Sendable, Hashable {
    public var commandId: String
    public var machineId: String
    public var stream: OutputStream
    public var seq: Int64
    public var chunk: String
    public init(commandId: String, machineId: String, stream: OutputStream, seq: Int64, chunk: String) {
        self.commandId = commandId; self.machineId = machineId; self.stream = stream; self.seq = seq; self.chunk = chunk
    }
}

public struct CommandResultEvent: Codable, Sendable, Hashable {
    public var command: CommandRecord
    public init(command: CommandRecord) { self.command = command }
}

// MARK: - settings

/// agent.json (agentConfig.schema.json).
public struct AgentConfig: Codable, Sendable, Hashable {
    public var hubURL: String
    public var hubCertFingerprint: String?
    /// Trust the hub by certificate authority: "system" or a PEM file path.
    public var hubCA: String?
    public var limaUser: String?
    public var brewUser: String?
    public var heartbeatIntervalSec: Int
    public var inventoryIntervalSec: Int
    public var bufferMaxHours: Int
    public var bufferMaxMB: Int
    public var reconnectMaxSec: Int
}

/// Hub settings (hubSettings.schema.json).
public struct HubSettings: Codable, Sendable, Hashable {
    public var unresponsiveAfterSec: Int
    public var offlineAfterSec: Int
    public var disconnectGraceSec: Int
    /// Days to keep finished commands / audit entries; 0 keeps everything.
    public var commandRetentionDays: Int
    public var auditRetentionDays: Int
    /// Notify the hub's channels when a device asks for vault access (nil: on).
    public var vaultRequestNotifications: Bool?
    public var notifiesVaultRequests: Bool { vaultRequestNotifications ?? true }
    /// Agents look up their public IP and location with ipapi.co (nil: off).
    public var publicIPLookup: Bool?
    public var looksUpPublicIP: Bool { publicIPLookup ?? false }
    /// Notification channels may reach loopback, private and CGNAT addresses
    /// (nil: off). Only an owner can change it.
    public var notifyLocalNetwork: Bool?
    public var notifiesLocalNetwork: Bool { notifyLocalNetwork ?? false }
    /// The hub's own name (SPEC §9; "" without one). Hubs that keep a name
    /// always send it; nil from older hubs. In a PUT, nil keeps the saved
    /// name and "" clears it (the hub cleans it and allows at most
    /// `HubChanged.maxNameLength` characters).
    public var name: String?
    public init(unresponsiveAfterSec: Int, offlineAfterSec: Int, disconnectGraceSec: Int, commandRetentionDays: Int = 0, auditRetentionDays: Int = 0) {
        self.unresponsiveAfterSec = unresponsiveAfterSec; self.offlineAfterSec = offlineAfterSec; self.disconnectGraceSec = disconnectGraceSec
        self.commandRetentionDays = commandRetentionDays; self.auditRetentionDays = auditRetentionDays
    }
    // Older hubs don't send the retention settings.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        unresponsiveAfterSec = try c.decode(Int.self, forKey: .unresponsiveAfterSec)
        offlineAfterSec = try c.decode(Int.self, forKey: .offlineAfterSec)
        disconnectGraceSec = try c.decode(Int.self, forKey: .disconnectGraceSec)
        commandRetentionDays = try c.decodeIfPresent(Int.self, forKey: .commandRetentionDays) ?? 0
        auditRetentionDays = try c.decodeIfPresent(Int.self, forKey: .auditRetentionDays) ?? 0
        vaultRequestNotifications = try c.decodeIfPresent(Bool.self, forKey: .vaultRequestNotifications)
        publicIPLookup = try c.decodeIfPresent(Bool.self, forKey: .publicIPLookup)
        notifyLocalNetwork = try c.decodeIfPresent(Bool.self, forKey: .notifyLocalNetwork)
        name = try c.decodeIfPresent(String.self, forKey: .name)
    }
}

/// UI metadata for one integer setting, mirroring its JSON Schema entry
/// (title, description, minimum, maximum, default, x-unit, x-display).
/// SettingsSchemaTests checks these tables against protocol/schema.
public struct SettingField: Sendable, Hashable, Identifiable {
    public let key: String
    public let title: String
    public let help: String
    public let min: Int
    public let max: Int
    public let defaultValue: Int
    public let unit: String
    /// Stored value / display == shown value (e.g. seconds shown as hours).
    public let display: Int
    public var id: String { key }

    public func shown(_ stored: Int) -> Int { stored / display }
    public func stored(_ shown: Int) -> Int { shown * display }
    public var shownRange: ClosedRange<Int> { (min / display)...(max / display) }
    public func isValid(_ stored: Int) -> Bool { (min...max).contains(stored) }
}

public enum SettingsSchema {
    public static let agent: [SettingField] = [
        SettingField(key: "heartbeatIntervalSec", title: "Heartbeat interval",
                     help: "How often the machine reports in. Lower values detect problems sooner but send more traffic. Unresponsive/offline thresholds on the hub assume about 15 s.",
                     min: 5, max: 300, defaultValue: 15, unit: "s", display: 1),
        SettingField(key: "inventoryIntervalSec", title: "Inventory interval",
                     help: "How often the full inventory (hardware, disks, network, updates, Lima, Homebrew) is collected. It is also collected on connect and on request.",
                     min: 3600, max: 604_800, defaultValue: 21600, unit: "h", display: 3600),
        SettingField(key: "bufferMaxHours", title: "Buffer duration",
                     help: "How far back the agent keeps heartbeats and power events while the hub is unreachable, so history can be filled in when it returns.",
                     min: 1, max: 336, defaultValue: 24, unit: "h", display: 1),
        SettingField(key: "bufferMaxMB", title: "Buffer size",
                     help: "Disk space the agent may use for that buffer. The oldest records are dropped first when it is full.",
                     min: 1, max: 1024, defaultValue: 10, unit: "MB", display: 1),
        SettingField(key: "reconnectMaxSec", title: "Reconnect max wait",
                     help: "Longest wait between reconnect attempts while the hub is unreachable. Retries start at 1 s and double up to this value. Lower = notices a returning hub sooner, at the cost of more connection attempts.",
                     min: 5, max: 600, defaultValue: 60, unit: "s", display: 1),
    ]

    public static let hub: [SettingField] = [
        SettingField(key: "unresponsiveAfterSec", title: "Unresponsive after",
                     help: "A connected machine is shown yellow (unresponsive) when no heartbeat arrived for this long. Default 45 s = 3 missed heartbeats.",
                     min: 10, max: 3600, defaultValue: 45, unit: "s", display: 1),
        SettingField(key: "offlineAfterSec", title: "Offline after",
                     help: "A machine is shown offline when no heartbeat arrived for this long, even if its connection still looks open. Must be greater than 'Unresponsive after'.",
                     min: 30, max: 86400, defaultValue: 120, unit: "s", display: 1),
        SettingField(key: "disconnectGraceSec", title: "Reconnect grace",
                     help: "After a connection closes, wait this long before showing the machine offline, so a quick reconnect (for example on wake) does not appear as an outage.",
                     min: 0, max: 60, defaultValue: 3, unit: "s", display: 1),
        SettingField(key: "commandRetentionDays", title: "Keep command history",
                     help: "Finished commands and their output older than this are deleted. 0 keeps them until the machine is removed.",
                     min: 0, max: 3650, defaultValue: 0, unit: "days", display: 1),
        SettingField(key: "auditRetentionDays", title: "Keep audit log",
                     help: "Audit log entries older than this are deleted. 0 keeps them forever.",
                     min: 0, max: 3650, defaultValue: 0, unit: "days", display: 1),
    ]

    /// Text settings in the Agent tab (no numeric range).
    public static let agentUsers: [(key: String, title: String, help: String)] = [
        ("limaUser", "Lima user", "Account that owns the Lima VMs (Lima is per user). Empty = the logged-in user."),
        ("brewUser", "Homebrew user", "Account used to run brew (brew refuses to run as root). Empty = the owner of the Homebrew installation."),
    ]
}

extension AgentConfig {
    public subscript(int key: String) -> Int {
        get {
            switch key {
            case "heartbeatIntervalSec": heartbeatIntervalSec
            case "inventoryIntervalSec": inventoryIntervalSec
            case "bufferMaxHours": bufferMaxHours
            case "bufferMaxMB": bufferMaxMB
            case "reconnectMaxSec": reconnectMaxSec
            default: 0
            }
        }
        set {
            switch key {
            case "heartbeatIntervalSec": heartbeatIntervalSec = newValue
            case "inventoryIntervalSec": inventoryIntervalSec = newValue
            case "bufferMaxHours": bufferMaxHours = newValue
            case "bufferMaxMB": bufferMaxMB = newValue
            case "reconnectMaxSec": reconnectMaxSec = newValue
            default: break
            }
        }
    }
}

extension HubSettings {
    public subscript(int key: String) -> Int {
        get {
            switch key {
            case "unresponsiveAfterSec": unresponsiveAfterSec
            case "offlineAfterSec": offlineAfterSec
            case "disconnectGraceSec": disconnectGraceSec
            case "commandRetentionDays": commandRetentionDays
            case "auditRetentionDays": auditRetentionDays
            default: 0
            }
        }
        set {
            switch key {
            case "unresponsiveAfterSec": unresponsiveAfterSec = newValue
            case "offlineAfterSec": offlineAfterSec = newValue
            case "disconnectGraceSec": disconnectGraceSec = newValue
            case "commandRetentionDays": commandRetentionDays = newValue
            case "auditRetentionDays": auditRetentionDays = newValue
            default: break
            }
        }
    }
}

// MARK: - ids

/// ULID generator (48-bit ms timestamp + 80 random bits, Crockford base32).
public enum ULID {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public static func make(_ date: Date = .now) -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        let ms = UInt64(max(0, date.timeIntervalSince1970 * 1000))
        for i in 0..<6 { bytes[i] = UInt8((ms >> (8 * (5 - UInt64(i)))) & 0xFF) }
        for i in 6..<16 { bytes[i] = UInt8.random(in: 0...255) }
        var hi = bytes[0..<8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        var lo = bytes[8..<16].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        var out = [Character](repeating: "0", count: 26)
        for i in stride(from: 25, through: 0, by: -1) {
            out[i] = alphabet[Int(lo & 0x1F)]
            lo = (lo >> 5) | (hi << 59)
            hi >>= 5
        }
        return String(out)
    }
}
