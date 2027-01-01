import Foundation

// Swift mirror of protocol/schema. The schemas are authoritative; FixtureTests
// decodes every fixture and checks nothing is lost on re-encode.

public let protocolVersion = 1

public enum MessageType {
    // agent -> hub
    public static let hello = "hello"
    public static let heartbeat = "heartbeat"
    public static let inventory = "inventory"
    public static let power = "power"
    public static let commandAccepted = "commandAccepted"
    public static let commandRejected = "commandRejected"
    public static let commandOutput = "commandOutput"
    public static let commandResult = "commandResult"
    public static let backfill = "backfill"
    // hub -> agent
    public static let welcome = "welcome"
    public static let ack = "ack"
    public static let command = "command"
    public static let cancel = "cancel"
    public static let requestInventory = "requestInventory"
    public static let watch = "watch"
    public static let secrets = "secrets"
    public static let proposalChanged = "proposal.changed"
    // hub -> admin
    public static let machineStatus = "machine.status"
    public static let machineHeartbeat = "machine.heartbeat"
    public static let machineInventory = "machine.inventory"
    public static let machineRemoved = "machine.removed"
    public static let commandOutputEvent = "command.output"
    public static let commandResultEvent = "command.result"
    public static let alarmChanged = "alarm.changed"
    public static let adminKeys = "adminKeys"
    public static let hubAddresses = "hubAddresses"
    public static let adminDevicesChanged = "adminDevices.changed"
    public static let vaultChanged = "vault.changed"
    public static let notificationPosted = "notification.posted"
    public static let hubChanged = "hub.changed"
    // live traffic (SPEC §22)
    public static let trafficWatch = "trafficWatch"
    public static let liveHeartbeat = "liveHeartbeat"
    public static let trafficSample = "trafficSample"
    public static let processListRequest = "processListRequest"
    public static let processList = "processList"
    public static let containerRequest = "containerRequest"
    public static let containerResponse = "containerResponse"
    public static let machineTraffic = "machine.traffic"
    // load-test recordings (SPEC §23)
    public static let loadTestChanged = "loadtest.changed"
}

/// A decoded WebSocket message.
public enum Message: Sendable, Hashable {
    case hello(Hello)
    case heartbeat(Heartbeat)
    case inventory(Inventory)
    case power(Power)
    case commandAccepted(CommandAccepted)
    case commandRejected(CommandRejected)
    case commandOutput(CommandOutput)
    case commandResult(CommandResult)
    case backfill(Backfill)
    case welcome(Welcome)
    case ack(Ack)
    case command(Command)
    case cancel(Cancel)
    case requestInventory
    case watch(Watch)
    case secrets(SecretsMessage)
    case proposalChanged(Proposal)
    case machineStatus(MachineStatusEvent)
    case machineHeartbeat(MachineHeartbeatEvent)
    case machineInventory(MachineInventoryEvent)
    case machineRemoved(MachineRemovedEvent)
    case commandOutputEvent(CommandOutputEvent)
    case commandResultEvent(CommandResultEvent)
    case alarmChanged(AlarmChange)
    case adminKeys(AdminKeysUpdate)
    case hubAddresses(HubAddressesUpdate)
    case adminDevicesChanged(AdminDevices)
    case vaultChanged(VaultChanged)
    case notificationPosted(PostedNotification)
    case hubChanged(HubChanged)
    case trafficWatch(TrafficWatch)
    case liveHeartbeat(LiveHeartbeat)
    case trafficSample(TrafficSample)
    case processListRequest(ProcessListRequest)
    case processList(ProcessList)
    case containerRequest(ContainerRequest)
    case containerResponse(ContainerResponse)
    case machineTraffic(MachineTraffic)
    case loadTestChanged(LoadTestChanged)
    /// A type this build does not know; ignored by clients.
    case unknown(type: String)
}

public struct Envelope: Codable, Sendable, Hashable {
    public var v: Int
    public var id: String
    public var ts: Date
    public var message: Message

    public init(id: String, ts: Date, message: Message) {
        self.v = protocolVersion
        self.id = id
        self.ts = ts
        self.message = message
    }

    enum CodingKeys: String, CodingKey { case v, type, id, ts, payload }

    public var type: String {
        switch message {
        case .hello: MessageType.hello
        case .heartbeat: MessageType.heartbeat
        case .inventory: MessageType.inventory
        case .power: MessageType.power
        case .commandAccepted: MessageType.commandAccepted
        case .commandRejected: MessageType.commandRejected
        case .commandOutput: MessageType.commandOutput
        case .commandResult: MessageType.commandResult
        case .backfill: MessageType.backfill
        case .welcome: MessageType.welcome
        case .ack: MessageType.ack
        case .command: MessageType.command
        case .cancel: MessageType.cancel
        case .requestInventory: MessageType.requestInventory
        case .watch: MessageType.watch
        case .secrets: MessageType.secrets
        case .proposalChanged: MessageType.proposalChanged
        case .machineStatus: MessageType.machineStatus
        case .machineHeartbeat: MessageType.machineHeartbeat
        case .machineInventory: MessageType.machineInventory
        case .machineRemoved: MessageType.machineRemoved
        case .commandOutputEvent: MessageType.commandOutputEvent
        case .commandResultEvent: MessageType.commandResultEvent
        case .alarmChanged: MessageType.alarmChanged
        case .adminKeys: MessageType.adminKeys
        case .hubAddresses: MessageType.hubAddresses
        case .adminDevicesChanged: MessageType.adminDevicesChanged
        case .vaultChanged: MessageType.vaultChanged
        case .notificationPosted: MessageType.notificationPosted
        case .hubChanged: MessageType.hubChanged
        case .trafficWatch: MessageType.trafficWatch
        case .liveHeartbeat: MessageType.liveHeartbeat
        case .trafficSample: MessageType.trafficSample
        case .processListRequest: MessageType.processListRequest
        case .processList: MessageType.processList
        case .containerRequest: MessageType.containerRequest
        case .containerResponse: MessageType.containerResponse
        case .machineTraffic: MessageType.machineTraffic
        case .loadTestChanged: MessageType.loadTestChanged
        case .unknown(let t): t
        }
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        v = try c.decode(Int.self, forKey: .v)
        id = try c.decode(String.self, forKey: .id)
        ts = try c.decode(Date.self, forKey: .ts)
        let type = try c.decode(String.self, forKey: .type)
        func p<T: Decodable>(_: T.Type) throws -> T { try c.decode(T.self, forKey: .payload) }
        switch type {
        case MessageType.hello: message = .hello(try p(Hello.self))
        case MessageType.heartbeat: message = .heartbeat(try p(Heartbeat.self))
        case MessageType.inventory: message = .inventory(try p(Inventory.self))
        case MessageType.power: message = .power(try p(Power.self))
        case MessageType.commandAccepted: message = .commandAccepted(try p(CommandAccepted.self))
        case MessageType.commandRejected: message = .commandRejected(try p(CommandRejected.self))
        case MessageType.commandOutput: message = .commandOutput(try p(CommandOutput.self))
        case MessageType.commandResult: message = .commandResult(try p(CommandResult.self))
        case MessageType.backfill: message = .backfill(try p(Backfill.self))
        case MessageType.welcome: message = .welcome(try p(Welcome.self))
        case MessageType.ack: message = .ack(try p(Ack.self))
        case MessageType.command: message = .command(try p(Command.self))
        case MessageType.cancel: message = .cancel(try p(Cancel.self))
        case MessageType.requestInventory: message = .requestInventory
        case MessageType.watch: message = .watch(try p(Watch.self))
        case MessageType.secrets: message = .secrets(try p(SecretsMessage.self))
        case MessageType.proposalChanged: message = .proposalChanged(try p(Proposal.self))
        case MessageType.machineStatus: message = .machineStatus(try p(MachineStatusEvent.self))
        case MessageType.machineHeartbeat: message = .machineHeartbeat(try p(MachineHeartbeatEvent.self))
        case MessageType.machineInventory: message = .machineInventory(try p(MachineInventoryEvent.self))
        case MessageType.machineRemoved: message = .machineRemoved(try p(MachineRemovedEvent.self))
        case MessageType.commandOutputEvent: message = .commandOutputEvent(try p(CommandOutputEvent.self))
        case MessageType.commandResultEvent: message = .commandResultEvent(try p(CommandResultEvent.self))
        case MessageType.alarmChanged: message = .alarmChanged(try p(AlarmChange.self))
        case MessageType.adminKeys: message = .adminKeys(try p(AdminKeysUpdate.self))
        case MessageType.hubAddresses: message = .hubAddresses(try p(HubAddressesUpdate.self))
        case MessageType.adminDevicesChanged: message = .adminDevicesChanged(try p(AdminDevices.self))
        case MessageType.vaultChanged: message = .vaultChanged(try p(VaultChanged.self))
        case MessageType.notificationPosted: message = .notificationPosted(try p(PostedNotification.self))
        case MessageType.hubChanged: message = .hubChanged(try p(HubChanged.self))
        case MessageType.trafficWatch: message = .trafficWatch(try p(TrafficWatch.self))
        case MessageType.liveHeartbeat: message = .liveHeartbeat(try p(LiveHeartbeat.self))
        case MessageType.trafficSample: message = .trafficSample(try p(TrafficSample.self))
        case MessageType.processListRequest: message = .processListRequest(try p(ProcessListRequest.self))
        case MessageType.processList: message = .processList(try p(ProcessList.self))
        case MessageType.containerRequest: message = .containerRequest(try p(ContainerRequest.self))
        case MessageType.containerResponse: message = .containerResponse(try p(ContainerResponse.self))
        case MessageType.machineTraffic: message = .machineTraffic(try p(MachineTraffic.self))
        case MessageType.loadTestChanged: message = .loadTestChanged(try p(LoadTestChanged.self))
        default: message = .unknown(type: type)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(v, forKey: .v)
        try c.encode(type, forKey: .type)
        try c.encode(id, forKey: .id)
        try c.encode(ts, forKey: .ts)
        switch message {
        case .hello(let x): try c.encode(x, forKey: .payload)
        case .heartbeat(let x): try c.encode(x, forKey: .payload)
        case .inventory(let x): try c.encode(x, forKey: .payload)
        case .power(let x): try c.encode(x, forKey: .payload)
        case .commandAccepted(let x): try c.encode(x, forKey: .payload)
        case .commandRejected(let x): try c.encode(x, forKey: .payload)
        case .commandOutput(let x): try c.encode(x, forKey: .payload)
        case .commandResult(let x): try c.encode(x, forKey: .payload)
        case .backfill(let x): try c.encode(x, forKey: .payload)
        case .welcome(let x): try c.encode(x, forKey: .payload)
        case .ack(let x): try c.encode(x, forKey: .payload)
        case .command(let x): try c.encode(x, forKey: .payload)
        case .cancel(let x): try c.encode(x, forKey: .payload)
        case .watch(let x): try c.encode(x, forKey: .payload)
        case .secrets(let x): try c.encode(x, forKey: .payload)
        case .proposalChanged(let x): try c.encode(x, forKey: .payload)
        case .machineStatus(let x): try c.encode(x, forKey: .payload)
        case .machineHeartbeat(let x): try c.encode(x, forKey: .payload)
        case .machineInventory(let x): try c.encode(x, forKey: .payload)
        case .machineRemoved(let x): try c.encode(x, forKey: .payload)
        case .commandOutputEvent(let x): try c.encode(x, forKey: .payload)
        case .commandResultEvent(let x): try c.encode(x, forKey: .payload)
        case .alarmChanged(let x): try c.encode(x, forKey: .payload)
        case .adminKeys(let x): try c.encode(x, forKey: .payload)
        case .hubAddresses(let x): try c.encode(x, forKey: .payload)
        case .adminDevicesChanged(let x): try c.encode(x, forKey: .payload)
        case .vaultChanged(let x): try c.encode(x, forKey: .payload)
        case .notificationPosted(let x): try c.encode(x, forKey: .payload)
        case .hubChanged(let x): try c.encode(x, forKey: .payload)
        case .trafficWatch(let x): try c.encode(x, forKey: .payload)
        case .liveHeartbeat(let x): try c.encode(x, forKey: .payload)
        case .trafficSample(let x): try c.encode(x, forKey: .payload)
        case .processListRequest(let x): try c.encode(x, forKey: .payload)
        case .processList(let x): try c.encode(x, forKey: .payload)
        case .containerRequest(let x): try c.encode(x, forKey: .payload)
        case .containerResponse(let x): try c.encode(x, forKey: .payload)
        case .machineTraffic(let x): try c.encode(x, forKey: .payload)
        case .loadTestChanged(let x): try c.encode(x, forKey: .payload)
        case .requestInventory, .unknown: try c.encode([String: String](), forKey: .payload)
        }
    }
}

// MARK: - agent -> hub

public enum OSKind: String, LenientStringEnum {
    case macos, linux, windows, unknown
    public static var unknownCase: Self { .unknown }
}

public struct Hello: Codable, Sendable, Hashable {
    public var agentVersion: String
    public var hostname: String
    public var os: OSKind
    public var osVersion: String
    public var osBuild: String
    public var bootTime: Date
    public var lastSeq: Int64
    public var epoch: String
}

public enum MemoryPressure: String, LenientStringEnum {
    case normal, warn, critical, unknown
    public static var unknownCase: Self { .unknown }
}

public struct Heartbeat: Codable, Sendable, Hashable {
    public var seq: Int64
    public var sampledAt: Date
    public var uptimeSec: Int64
    public var idleSeconds: Int64
    public var consoleUser: String?
    public var load1: Double
    /// 5- and 15-minute load averages; nil on Windows and from older agents.
    public var load5: Double?
    public var load15: Double?
    public var memoryPressure: MemoryPressure
    public var diskFreeBytes: Int64
    public var services: [ServiceState]?
    public var files: [FileState]?
    public var ports: [PortState]?
    /// Cumulative interface counters (SPEC §22); nil from older agents.
    public var net: NetCounters?
    public var cpu: CPUUsage?
    public var memory: MemoryUsage?
    public var disks: [DiskUsage]?
    /// Disk I/O rates since the previous heartbeat; nil on the first one, on Windows and from older agents.
    public var diskIO: DiskIO?
    /// Temperatures and fans; nil where none are readable and from older agents.
    public var thermal: Thermal?
    /// The No Sleep session; nil from older agents.
    public var noSleep: NoSleepStatus?
    public init(seq: Int64, sampledAt: Date, uptimeSec: Int64, idleSeconds: Int64, consoleUser: String?, load1: Double, memoryPressure: MemoryPressure, diskFreeBytes: Int64, services: [ServiceState]? = nil) {
        self.seq = seq; self.sampledAt = sampledAt; self.uptimeSec = uptimeSec; self.idleSeconds = idleSeconds; self.consoleUser = consoleUser
        self.load1 = load1; self.memoryPressure = memoryPressure; self.diskFreeBytes = diskFreeBytes; self.services = services
    }
    // consoleUser is required-but-nullable on the wire: always encode it.
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(seq, forKey: .seq)
        try c.encode(sampledAt, forKey: .sampledAt)
        try c.encode(uptimeSec, forKey: .uptimeSec)
        try c.encode(idleSeconds, forKey: .idleSeconds)
        try c.encode(consoleUser, forKey: .consoleUser)
        try c.encode(load1, forKey: .load1)
        try c.encodeIfPresent(load5, forKey: .load5)
        try c.encodeIfPresent(load15, forKey: .load15)
        try c.encode(memoryPressure, forKey: .memoryPressure)
        try c.encode(diskFreeBytes, forKey: .diskFreeBytes)
        try c.encodeIfPresent(services, forKey: .services)
        try c.encodeIfPresent(files, forKey: .files)
        try c.encodeIfPresent(ports, forKey: .ports)
        try c.encodeIfPresent(net, forKey: .net)
        try c.encodeIfPresent(cpu, forKey: .cpu)
        try c.encodeIfPresent(memory, forKey: .memory)
        try c.encodeIfPresent(disks, forKey: .disks)
        try c.encodeIfPresent(diskIO, forKey: .diskIO)
        try c.encodeIfPresent(thermal, forKey: .thermal)
        try c.encodeIfPresent(noSleep, forKey: .noSleep)
    }
}

public enum PowerEvent: String, LenientStringEnum {
    case willSleep, didWake, willPowerOff, willRestart, unknown
    public static var unknownCase: Self { .unknown }
}

public struct Power: Codable, Sendable, Hashable {
    public var seq: Int64
    public var sampledAt: Date
    public var event: PowerEvent
    public init(seq: Int64, sampledAt: Date, event: PowerEvent) { self.seq = seq; self.sampledAt = sampledAt; self.event = event }
}

/// A buffered record inside a backfill: a heartbeat or a power event.
public enum BufferedRecord: Codable, Sendable, Hashable {
    case heartbeat(Heartbeat)
    case power(Power)

    enum CodingKeys: String, CodingKey { case type, payload }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .type) {
        case MessageType.heartbeat: self = .heartbeat(try c.decode(Heartbeat.self, forKey: .payload))
        case MessageType.power: self = .power(try c.decode(Power.self, forKey: .payload))
        case let t: throw DecodingError.dataCorruptedError(forKey: .type, in: c, debugDescription: "unknown record type \(t)")
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .heartbeat(let h): try c.encode(MessageType.heartbeat, forKey: .type); try c.encode(h, forKey: .payload)
        case .power(let p): try c.encode(MessageType.power, forKey: .type); try c.encode(p, forKey: .payload)
        }
    }
}

public struct Backfill: Codable, Sendable, Hashable {
    public var records: [BufferedRecord]
    public var dropped: Int64
}

public struct Welcome: Codable, Sendable, Hashable {
    public var ackSeq: Int64
    public var serverTime: Date
    public var hubId: String
    public var adminKeys: [AdminKey]
    public var keySet: Signed?
    /// Every address on which the hub presents its own pinned key, most
    /// portable first (SPEC §4.3); nil from older hubs.
    public var hubAddresses: [HubAddress]?
}

public struct Ack: Codable, Sendable, Hashable {
    public var ackSeq: Int64
}

/// How a system runs (SPEC §16.2).
public struct Virtualization: Codable, Sendable, Hashable {
    public var type: String // physical | vm | container | unknown
    public var technology: String?
    public var cloud: String?
    /// EC2 instance id (from the board asset tag).
    public var instanceId: String?
    public init(type: String, technology: String? = nil, cloud: String? = nil, instanceId: String? = nil) {
        self.type = type; self.technology = technology; self.cloud = cloud; self.instanceId = instanceId
    }
}

public struct Disk: Codable, Sendable, Hashable {
    public var mount: String
    public var totalBytes: Int64
    public var freeBytes: Int64
}

/// A network or shared filesystem (NFS, SMB, AFP, WebDAV, SSHFS, a VM host share).
public struct NetworkMount: Codable, Sendable, Hashable {
    public var type: String
    public var source: String
    public var mount: String
    public var totalBytes: Int64?
    public var freeBytes: Int64?
    /// Asking the share for its size timed out (a hung mount).
    public var notResponding: Bool?

    public init(type: String, source: String, mount: String, totalBytes: Int64? = nil, freeBytes: Int64? = nil, notResponding: Bool? = nil) {
        self.type = type; self.source = source; self.mount = mount
        self.totalBytes = totalBytes; self.freeBytes = freeBytes; self.notResponding = notResponding
    }
}

public struct NetworkInterface: Codable, Sendable, Hashable {
    public var name: String
    public var ipv4: [String]
    public var ipv6: [String]
    public var mac: String?
    public var isTailscale: Bool?
    /// The default route goes out through this interface.
    public var primary: Bool?
    /// The IPv4 addresses with their prefix length (192.0.2.21/24); nil from older agents.
    public var ipv4Cidrs: [String]?
}

public struct SoftwareUpdate: Codable, Sendable, Hashable {
    public var label: String
    public var title: String
    public var version: String?
    public var restartRequired: Bool?
    public var recommended: Bool?
}

public struct LimaVM: Codable, Sendable, Hashable {
    public var name: String
    public var status: String
    public var cpus: Int?
    public var memory: Int64?
    public var disk: Int64?
    public var arch: String?
    public var isRunning: Bool { status.lowercased() == "running" }
}

public struct Homebrew: Codable, Sendable, Hashable {
    public var installed: Bool
    public var outdatedCount: Int
}

public struct Inventory: Codable, Sendable, Hashable {
    public var os: OSKind?
    public var hostname: String?
    public var computerName: String?
    public var localHostName: String?
    public var serial: String?
    public var hardwareUUID: String?
    public var modelIdentifier: String?
    public var chip: String?
    public var memoryBytes: Int64?
    public var cpuCores: Int?
    public var arch: String?
    public var virtualization: Virtualization?
    public var osVersion: String?
    public var osBuild: String?
    public var uptimeSec: Int64?
    public var bootTime: Date?
    public var disks: [Disk]?
    public var networkMounts: [NetworkMount]?
    public var interfaces: [NetworkInterface]?
    /// Public IP and approximate location; only while the hub setting publicIPLookup is on.
    public var publicNetwork: PublicNetwork?
    public var softwareUpdates: [SoftwareUpdate]?
    public var softwareUpdatesCheckedAt: Date?
    public var fileVault: Bool?
    public var sip: Bool?
    public var screenSharingEnabled: Bool?
    public var remoteLoginEnabled: Bool?
    public var autoLoginUser: String?
    public var limaVMs: [LimaVM]?
    /// Docker and Podman engines with their counts.
    public var containerEngines: [ContainerEngine]?
    public var services: [ServiceInfo]?
    public var localUsers: [LocalUser]?
    public var software: [Software]?
    public var remoteDesktop: [RemoteDesktop]?
    /// The SSH server's host keys, for pinning.
    public var sshHostKeys: [SSHHostKey]?
    /// The agent's public keys for machine secrets (absent: read-only or older agent).
    public var secretKeys: [SecretKey]?
    public var secrets: [SecretStatus]?
    public var readOnly: Bool?
    /// How the agent is installed and whether it can update itself (absent: older agent).
    public var agentInstall: AgentInstall?
    public var homebrew: Homebrew?
    public var agentConfig: AgentConfig?
    public var agentVersion: String
    public var collectedAt: Date
    public var errors: [String: String]
}

/// One host key of the machine's SSH server: its type (ssh-ed25519,
/// ecdsa-sha2-nistp256, ssh-rsa…) and OpenSSH SHA-256 fingerprint
/// ("SHA256:" + unpadded base64), as `ssh-keygen -lf` prints it.
public struct SSHHostKey: Codable, Sendable, Hashable {
    public var type: String
    public var fingerprint: String
    public init(type: String, fingerprint: String) { self.type = type; self.fingerprint = fingerprint }
}

/// A desktop server the machine offers.
public struct RemoteDesktop: Codable, Sendable, Hashable {
    /// vnc or rdp.
    public var `protocol`: String
    public var port: Int
    public init(protocol p: String, port: Int) { self.protocol = p; self.port = port }
}

/// An installed package or application.
public struct Software: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var version: String
    /// deb, rpm, apk, app, brew, cask or windows.
    public var source: String
    public var arch: String?
    public var publisher: String?
    /// macOS bundle identifier ("id" on the wire).
    public var bundleId: String?
    public var id: String { "\(source)/\(name)/\(version)" }

    enum CodingKeys: String, CodingKey { case name, version, source, arch, publisher, bundleId = "id" }
}

/// GET /api/v1/software result: a machine that has the software.
public struct SoftwareMatch: Codable, Sendable, Hashable, Identifiable {
    public var machineId: String
    public var software: Software
    public var id: String { machineId + "/" + software.id }

    enum Key: String, CodingKey { case machineId }
    public init(from decoder: any Decoder) throws {
        machineId = try decoder.container(keyedBy: Key.self).decode(String.self, forKey: .machineId)
        software = try Software(from: decoder)
    }
    public func encode(to encoder: any Encoder) throws {
        try software.encode(to: encoder)
        var c = encoder.container(keyedBy: Key.self)
        try c.encode(machineId, forKey: .machineId)
    }
}

/// A login account on the machine (root and regular users).
public struct LocalUser: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var uid: Int
    public var fullName: String?
    public var home: String?
    public var shell: String?
    public var admin: Bool?
    public var id: String { name }
}

public struct CommandAccepted: Codable, Sendable, Hashable {
    public var commandId: String
    public var startedAt: Date
}

public enum OutputStream: String, LenientStringEnum {
    case stdout, stderr, unknown
    public static var unknownCase: Self { .unknown }
}

public struct CommandOutput: Codable, Sendable, Hashable {
    public var commandId: String
    public var stream: OutputStream
    public var seq: Int64
    public var chunk: String
}

public enum CommandStatus: String, LenientStringEnum {
    case queued, sent, running, succeeded, failed, timedOut, cancelled, rejected, expired, unknown
    public static var unknownCase: Self { .unknown }

    /// Finished one way or another.
    public var isTerminal: Bool {
        switch self {
        case .queued, .sent, .running: false
        default: true
        }
    }
}

public struct CommandRejected: Codable, Sendable, Hashable {
    public var commandId: String
    public var reason: String
    public var detail: String?
}

public struct CommandResult: Codable, Sendable, Hashable {
    public var commandId: String
    public var exitCode: Int?
    public var durationMs: Int64
    public var status: CommandStatus
    public var error: String?
    public var stdoutTruncated: Bool?
    public var stderrTruncated: Bool?
}

// MARK: - hub -> agent

/// hub -> agent: this machine's command inside a signed batch.
public struct Command: Codable, Sendable, Hashable {
    public var commandId: String
    public var batch: Signed
}

public struct Cancel: Codable, Sendable, Hashable {
    public var commandId: String
    public var cancel: Signed
}
