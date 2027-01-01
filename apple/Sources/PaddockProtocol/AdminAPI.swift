import Foundation

// Admin API and admin event models (machine.schema.json and friends).

public enum MachineState: String, LenientStringEnum {
    case online, unresponsive, sleeping, shuttingDown, offline, neverSeen, unknown
    public static var unknownCase: Self { .unknown }
}

public enum UserActivity: String, LenientStringEnum {
    case active, idle, away, noUser, unknown
    public static var unknownCase: Self { .unknown }
}

public struct MachineSummary: Codable, Sendable, Hashable {
    public var pendingUpdates: Int
    public var limaRunning: Int
    public var limaTotal: Int
    /// Docker and Podman engines and their counts (from the inventory).
    public var containerEngines: [ContainerEngine]?
    public var screenSharingEnabled: Bool?
    public var remoteLoginEnabled: Bool?
    public var primaryIPv4: String?
    /// The interface primaryIPv4 is on.
    public var primaryInterface: String?
    /// The machine's Tailscale address, if it's on a tailnet.
    public var tailscaleIPv4: String?
    public var chip: String?
    public var modelIdentifier: String?
    public var arch: String?
    public var virtualization: Virtualization?
    /// Size of the system disk (for free %).
    public var diskTotalBytes: Int64?
    public var cpuCores: Int?
    /// Read-only agent: built without a command runner, refuses every command.
    public var readOnly: Bool?
    /// Desktop servers the machine offers (VNC, RDP).
    public var remoteDesktop: [RemoteDesktop]?
    /// The SSH server's host keys (from the inventory), for pinning.
    public var sshHostKeys: [SSHHostKey]?
    /// How the agent is installed and whether it can update itself (absent: older agent).
    public var agentInstall: AgentInstall?
    /// Public IP and approximate location (from the inventory; only while the hub setting is on).
    public var publicNetwork: PublicNetwork?

    public init(pendingUpdates: Int = 0, limaRunning: Int = 0, limaTotal: Int = 0, screenSharingEnabled: Bool? = nil,
                remoteLoginEnabled: Bool? = nil, primaryIPv4: String? = nil, chip: String? = nil, modelIdentifier: String? = nil,
                arch: String? = nil, virtualization: Virtualization? = nil, diskTotalBytes: Int64? = nil, cpuCores: Int? = nil,
                readOnly: Bool? = nil, agentInstall: AgentInstall? = nil) {
        self.readOnly = readOnly; self.agentInstall = agentInstall
        self.arch = arch; self.virtualization = virtualization; self.diskTotalBytes = diskTotalBytes; self.cpuCores = cpuCores
        self.pendingUpdates = pendingUpdates; self.limaRunning = limaRunning; self.limaTotal = limaTotal
        self.screenSharingEnabled = screenSharingEnabled; self.remoteLoginEnabled = remoteLoginEnabled; self.primaryIPv4 = primaryIPv4; self.chip = chip; self.modelIdentifier = modelIdentifier
    }
}

public struct Machine: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var hardwareUUID: String
    public var serial: String
    public var hostname: String
    public var displayName: String
    public var tags: [String]
    public var notes: String
    public var screenSharingHost: String?
    public var kind: String
    public var os: OSKind?
    public var status: MachineState
    public var statusChangedAt: Date?
    public var activity: UserActivity
    public var consoleUser: String?
    public var idleSeconds: Int64?
    public var osVersion: String?
    public var osBuild: String?
    public var agentVersion: String?
    public var uptimeSec: Int64?
    public var load1: Double?
    /// 5- and 15-minute load averages (hub memory); nil on Windows and from older agents.
    public var load5: Double?
    public var load15: Double?
    public var memoryPressure: MemoryPressure?
    public var diskFreeBytes: Int64?
    public var lastPowerEvent: PowerEvent?
    public var firstSeenAt: Date
    public var lastSeenAt: Date?
    public var lastHeartbeatAt: Date?
    public var connectedAt: Date?
    public var disconnectedAt: Date?
    public var lastBootAt: Date?
    public var lastUserActivityAt: Date?
    public var lastInventoryAt: Date?
    /// Set while two agents use this machine's identity and keep replacing
    /// each other's connection (a cloned VM, an old agent service).
    public var duplicateAgentSince: Date?
    /// The watched services' latest states (service alarm rules).
    public var services: [ServiceState]?
    /// Watched paths and local ports (fileAge / port rules).
    public var files: [FileState]?
    public var ports: [PortState]?
    /// Latest heartbeat's CPU, memory and local disks (SPEC §29; nil from older agents or right after a hub restart).
    public var cpu: CPUUsage?
    public var memory: MemoryUsage?
    public var disks: [DiskUsage]?
    /// Latest heartbeat's disk I/O rates (nil from older agents, Windows, or right after a hub restart).
    public var diskIO: DiskIO?
    /// Latest heartbeat's temperatures and fans (nil where none are readable, from older agents, or right after a hub restart).
    public var thermal: Thermal?
    /// Latest heartbeat's No Sleep session (nil from older agents, or right after a hub restart).
    public var noSleep: NoSleepStatus?
    /// Latest heartbeat's cumulative interface counters (two of them make rates).
    public var net: NetCounters?
    public var summary: MachineSummary

    public init(id: String, hardwareUUID: String = "", serial: String = "", hostname: String, displayName: String? = nil,
                tags: [String] = [], notes: String = "", screenSharingHost: String? = nil, kind: String = "mac", os: OSKind? = nil,
                status: MachineState, statusChangedAt: Date? = nil, activity: UserActivity = .unknown,
                consoleUser: String? = nil, idleSeconds: Int64? = nil, osVersion: String? = nil, osBuild: String? = nil,
                agentVersion: String? = nil, uptimeSec: Int64? = nil, load1: Double? = nil, memoryPressure: MemoryPressure? = nil,
                diskFreeBytes: Int64? = nil, lastPowerEvent: PowerEvent? = nil, firstSeenAt: Date = .now,
                lastSeenAt: Date? = nil, lastHeartbeatAt: Date? = nil, connectedAt: Date? = nil, disconnectedAt: Date? = nil,
                lastBootAt: Date? = nil, lastUserActivityAt: Date? = nil, lastInventoryAt: Date? = nil,
                duplicateAgentSince: Date? = nil, services: [ServiceState]? = nil, summary: MachineSummary = MachineSummary()) {
        self.id = id; self.hardwareUUID = hardwareUUID; self.serial = serial; self.hostname = hostname
        self.displayName = displayName ?? hostname; self.tags = tags; self.notes = notes; self.screenSharingHost = screenSharingHost
        self.kind = kind; self.os = os; self.status = status; self.statusChangedAt = statusChangedAt; self.activity = activity
        self.consoleUser = consoleUser; self.idleSeconds = idleSeconds; self.osVersion = osVersion; self.osBuild = osBuild
        self.agentVersion = agentVersion; self.uptimeSec = uptimeSec; self.load1 = load1; self.memoryPressure = memoryPressure
        self.diskFreeBytes = diskFreeBytes; self.lastPowerEvent = lastPowerEvent; self.firstSeenAt = firstSeenAt
        self.lastSeenAt = lastSeenAt; self.lastHeartbeatAt = lastHeartbeatAt; self.connectedAt = connectedAt
        self.disconnectedAt = disconnectedAt; self.lastBootAt = lastBootAt; self.lastUserActivityAt = lastUserActivityAt
        self.lastInventoryAt = lastInventoryAt; self.duplicateAgentSince = duplicateAgentSince; self.services = services; self.summary = summary
    }

    /// Name to show: displayName, falling back to hostname.
    public var name: String { displayName.isEmpty ? hostname : displayName }
}

/// Percent of all CPU time since the previous heartbeat; nil fields aren't reported by that OS.
public struct CPUUsage: Codable, Sendable, Hashable {
    public var usedPercent: Double
    public var user: Double?
    public var system: Double?
    public var nice: Double?
    public var iowait: Double?
    public var irq: Double?
    public var steal: Double?
    public var idle: Double?
    public init(usedPercent: Double, user: Double? = nil, system: Double? = nil, nice: Double? = nil, iowait: Double? = nil,
                irq: Double? = nil, steal: Double? = nil, idle: Double? = nil) {
        self.usedPercent = usedPercent; self.user = user; self.system = system; self.nice = nice
        self.iowait = iowait; self.irq = irq; self.steal = steal; self.idle = idle
    }
}

/// Disk I/O per second over whole physical disks.
public struct DiskIO: Codable, Sendable, Hashable {
    public var readBytesPerSec: Double
    public var writeBytesPerSec: Double
    public var readOpsPerSec: Double?
    public var writeOpsPerSec: Double?
    public init(readBytesPerSec: Double, writeBytesPerSec: Double, readOpsPerSec: Double? = nil, writeOpsPerSec: Double? = nil) {
        self.readBytesPerSec = readBytesPerSec; self.writeBytesPerSec = writeBytesPerSec
        self.readOpsPerSec = readOpsPerSec; self.writeOpsPerSec = writeOpsPerSec
    }
}

public struct MemoryUsage: Codable, Sendable, Hashable {
    public var totalBytes: UInt64
    public var usedBytes: UInt64
    public var cachedBytes: UInt64?
    public var freeBytes: UInt64?
    public var swapTotalBytes: UInt64?
    public var swapUsedBytes: UInt64?
    public init(totalBytes: UInt64, usedBytes: UInt64, cachedBytes: UInt64? = nil, freeBytes: UInt64? = nil,
                swapTotalBytes: UInt64? = nil, swapUsedBytes: UInt64? = nil) {
        self.totalBytes = totalBytes; self.usedBytes = usedBytes; self.cachedBytes = cachedBytes; self.freeBytes = freeBytes
        self.swapTotalBytes = swapTotalBytes; self.swapUsedBytes = swapUsedBytes
    }
    public var usedFraction: Double { totalBytes == 0 ? 0 : min(1, Double(usedBytes) / Double(totalBytes)) }
}

public struct DiskUsage: Codable, Sendable, Hashable {
    public var mount: String
    public var fsType: String?
    public var totalBytes: Int64
    public var freeBytes: Int64
    public init(mount: String, fsType: String? = nil, totalBytes: Int64, freeBytes: Int64) {
        self.mount = mount; self.fsType = fsType; self.totalBytes = totalBytes; self.freeBytes = freeBytes
    }
    public var usedFraction: Double { totalBytes <= 0 ? 0 : min(1, max(0, 1 - Double(freeBytes) / Double(totalBytes))) }
}

public struct MachineDetail: Codable, Sendable, Hashable {
    public var machine: Machine
    public var inventory: Inventory?

    public init(machine: Machine, inventory: Inventory?) { self.machine = machine; self.inventory = inventory }

    // inventory is required-but-nullable on the wire.
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(machine, forKey: .machine)
        try c.encode(inventory, forKey: .inventory)
    }
}

public struct StatusEvent: Codable, Sendable, Hashable {
    public var machineId: String
    public var from: MachineState
    public var to: MachineState
    public var at: Date
    public var reason: String
    public init(machineId: String, from: MachineState, to: MachineState, at: Date, reason: String) {
        self.machineId = machineId; self.from = from; self.to = to; self.at = at; self.reason = reason
    }
}

public struct MachinePatch: Codable, Sendable, Hashable {
    public var displayName: String?
    public var tags: [String]?
    public var notes: String?
    /// "" clears it.
    public var screenSharingHost: String?
    public init(displayName: String? = nil, tags: [String]? = nil, notes: String? = nil, screenSharingHost: String? = nil) {
        self.displayName = displayName; self.tags = tags; self.notes = notes; self.screenSharingHost = screenSharingHost
    }
}

public struct EnrollRequest: Codable, Sendable, Hashable {
    public var enrollmentToken: String
    public var hardwareUUID: String
    public var serial: String
    public var hostname: String
    public var os: OSKind?
    public var firmwareUUID: String?
    public var machineId: String?
}

public struct MergeRequest: Codable, Sendable, Hashable {
    public var from: String
    public init(from: String) { self.from = from }
}

/// GET /api/v1/hub
public struct HubInfo: Codable, Sendable, Hashable {
    public var hubId: String
    public var fingerprint: String
    /// The hub's internet address in public mode (SPEC §8.4); nil or empty otherwise.
    public var publicURL: String?
    public var adminKeys: [AdminKey]
    /// The hub's version, its database schema version and when it last kept
    /// a copy of the database before upgrading it (nil on older hubs).
    public var version: String?
    public var schemaVersion: Int?
    public var lastUpgradeCopyAt: Date?
    /// The /mcp endpoint is on (PADDOCK_MCP=on; nil on older hubs).
    public var mcpEnabled: Bool?
    /// The caller's own access (SPEC §34.2; nil on older hubs): its key,
    /// its role and scopes, and "pending" while it waits for approval (then
    /// only hubId, fingerprint, adminKeyId, scopes [], status and roleHint
    /// are sent) or "approved".
    public var adminKeyId: String?
    public var role: String?
    public var scopes: [String]?
    public var status: String?
    public var roleHint: String?
    /// Every address on which the hub presents its own pinned key, most
    /// portable first (public, tailnet, lan; SPEC §4.3). nil on older hubs
    /// and while waiting for approval.
    public var addresses: [HubAddress]?
    /// The hub's own name (SPEC §9), "" without one. nil from older hubs
    /// and while waiting for approval.
    public var name: String?
}

/// hub.changed (hub → every approved device): the hub's own name changed.
public struct HubChanged: Codable, Sendable, Hashable {
    /// The hub's name now; "" when it has none.
    public var name: String
    public init(name: String) { self.name = name }
    /// The longest name a hub keeps, in Unicode scalars (the schema's maxLength).
    public static let maxNameLength = 64
}

/// The hub's node on the user's tailnet (GET /api/v1/tailscale).
public struct TailscaleStatus: Codable, Sendable, Hashable {
    public var enabled: Bool
    /// off, starting, needsLogin, needsApproval, running, error
    public var state: String
    public var loginURL: String?
    public var dnsName: String?
    public var ips: [String]?
    public var tailnet: String?
    public var url: String?
    public var error: String?

    public init(enabled: Bool, state: String, loginURL: String? = nil, dnsName: String? = nil, ips: [String]? = nil,
                tailnet: String? = nil, url: String? = nil, error: String? = nil) {
        self.enabled = enabled; self.state = state; self.loginURL = loginURL; self.dnsName = dnsName
        self.ips = ips; self.tailnet = tailnet; self.url = url; self.error = error
    }
}

public struct TailscaleDisableRequest: Codable, Sendable, Hashable {
    public var signOut: Bool
    public init(signOut: Bool) { self.signOut = signOut }
}

public struct EnrollResponse: Codable, Sendable, Hashable {
    public var agentId: String
    public var agentToken: String
    public var hubId: String
    public var adminKeys: [AdminKey]
    /// The hub's latest signed admin key set (nil before any, and from older
    /// hubs): agents take roles only from it, never from `adminKeys`.
    public var keySet: Signed?
}

public struct EnrollmentTokenRequest: Codable, Sendable, Hashable {
    public static let maxUses = 100_000, maxHours = 24 * 366, maxLabel = 80
    public var uses: Int
    public var expiresInHours: Int
    /// Bind the token to an existing machine: the new installation takes over its record.
    public var replaceMachineId: String?
    /// Names a long-lived token (a launch template, a golden image) so admins can find and revoke it.
    public var label: String?
    public init(uses: Int, expiresInHours: Int, replaceMachineId: String? = nil, label: String? = nil) {
        self.uses = uses; self.expiresInHours = expiresInHours; self.replaceMachineId = replaceMachineId; self.label = label
    }
}

public struct EnrollmentTokenResponse: Codable, Sendable, Hashable {
    /// The token's public id, for revoking (older hubs don't send it).
    public var id: String?
    public var token: String
    public var uses: Int
    public var expiresAt: Date
    public var replaceMachineId: String?
    public var label: String?
}

/// A token that can still enroll machines (GET /api/v1/enrollment-tokens; never its secret).
public struct EnrollmentTokenInfo: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var label: String?
    public var usesRemaining: Int
    public var used: Int
    public var expiresAt: Date
    public var createdAt: Date
    public var createdBy: String?
    public var lastUsedAt: Date?
    public var replaceMachineId: String?
}

// MARK: - events (hub -> admin)

public struct MachineStatusEvent: Codable, Sendable, Hashable {
    public var from: MachineState
    public var to: MachineState
    public var reason: String
    public var machine: Machine
    public init(from: MachineState, to: MachineState, reason: String, machine: Machine) {
        self.from = from; self.to = to; self.reason = reason; self.machine = machine
    }
}

public struct MachineHeartbeatEvent: Codable, Sendable, Hashable {
    public var machine: Machine
    public init(machine: Machine) { self.machine = machine }
}

public struct MachineInventoryEvent: Codable, Sendable, Hashable {
    public var machineId: String
    public var collectedAt: Date
    public init(machineId: String, collectedAt: Date) { self.machineId = machineId; self.collectedAt = collectedAt }
}

public struct MachineRemovedEvent: Codable, Sendable, Hashable {
    public var machineId: String
    public init(machineId: String) { self.machineId = machineId }
}
