import Foundation

/// Hub -> agent: list your processes now (SPEC §29 step 2).
public struct ProcessListRequest: Codable, Sendable, Hashable {
    public var requestId: String
    public init(requestId: String) { self.requestId = requestId }
}

/// A machine's processes right now; `GET /api/v1/machines/{id}/processes`.
public struct ProcessList: Codable, Sendable, Hashable {
    public var requestId: String
    public var machineId: String?
    public var sampledAt: Date
    public var totals: ProcessTotals
    public var processes: [ProcessEntry]
    public var truncated: Bool?
    public init(requestId: String, machineId: String? = nil, sampledAt: Date, totals: ProcessTotals, processes: [ProcessEntry], truncated: Bool? = nil) {
        self.requestId = requestId; self.machineId = machineId; self.sampledAt = sampledAt; self.totals = totals
        self.processes = processes; self.truncated = truncated
    }
}

public struct ProcessTotals: Codable, Sendable, Hashable {
    public var count: Int
    public var running: Int
    public var sleeping: Int
    public var stopped: Int?
    public var zombie: Int
    public var users: Int
    public var cpuPercent: Double
    public var memPercent: Double?
    public var cores: Int?
    public init(count: Int, running: Int, sleeping: Int, stopped: Int? = nil, zombie: Int, users: Int, cpuPercent: Double,
                memPercent: Double? = nil, cores: Int? = nil) {
        self.count = count; self.running = running; self.sleeping = sleeping; self.stopped = stopped; self.zombie = zombie
        self.users = users; self.cpuPercent = cpuPercent; self.memPercent = memPercent; self.cores = cores
    }
}

public enum ProcessState: String, LenientStringEnum {
    case running, sleeping, idle, stopped, zombie, other
    public static var unknownCase: Self { .other }
}

public struct ProcessEntry: Codable, Sendable, Hashable, Identifiable {
    public var pid: Int
    public var ppid: Int?
    public var name: String
    public var command: String?
    public var user: String?
    public var state: ProcessState
    /// Of one core: 100 = one core busy.
    public var cpuPercent: Double
    public var memBytes: UInt64
    public var threads: Int?
    public var startedAt: Date?
    public var id: Int { pid }
    public init(pid: Int, ppid: Int? = nil, name: String, command: String? = nil, user: String? = nil, state: ProcessState,
                cpuPercent: Double, memBytes: UInt64, threads: Int? = nil, startedAt: Date? = nil) {
        self.pid = pid; self.ppid = ppid; self.name = name; self.command = command; self.user = user; self.state = state
        self.cpuPercent = cpuPercent; self.memBytes = memBytes; self.threads = threads; self.startedAt = startedAt
    }
}
