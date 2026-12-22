import Foundation

/// CPU, memory and system-disk usage over time (SPEC §29),
/// `GET /api/v1/machines/{id}/metrics?hours=N`.
public struct MetricsHistory: Codable, Sendable, Hashable {
    public var machineId: String
    public var since: Date
    public var stepSec: Int
    public var points: [MetricsPoint]
    public init(machineId: String, since: Date, stepSec: Int, points: [MetricsPoint]) {
        self.machineId = machineId; self.since = since; self.stepSec = stepSec; self.points = points
    }
}

/// Averages over one step, in percent (disk I/O: per second); nil when not reported.
public struct MetricsPoint: Codable, Sendable, Hashable {
    public var at: Date
    public var cpu: Double?
    public var user: Double?
    public var system: Double?
    public var iowait: Double?
    public var steal: Double?
    public var memory: Double?
    public var cache: Double?
    public var disk: Double?
    /// Local disk I/O per second: bytes and operations.
    public var diskRead: Double?
    public var diskWrite: Double?
    public var diskReadOps: Double?
    public var diskWriteOps: Double?
    public init(at: Date, cpu: Double? = nil, user: Double? = nil, system: Double? = nil, iowait: Double? = nil, steal: Double? = nil,
                memory: Double? = nil, cache: Double? = nil, disk: Double? = nil,
                diskRead: Double? = nil, diskWrite: Double? = nil, diskReadOps: Double? = nil, diskWriteOps: Double? = nil) {
        self.at = at; self.cpu = cpu; self.user = user; self.system = system; self.iowait = iowait; self.steal = steal
        self.memory = memory; self.cache = cache; self.disk = disk
        self.diskRead = diskRead; self.diskWrite = diskWrite; self.diskReadOps = diskReadOps; self.diskWriteOps = diskWriteOps
    }
}
