import Foundation

// Live traffic (SPEC §22, M10) and load-test recordings (§23, M11).

public struct InterfaceCounters: Codable, Sendable, Hashable {
    public var name: String
    public var rxBytes: UInt64
    public var txBytes: UInt64
    public var rxPackets: UInt64
    public var txPackets: UInt64
    public init(name: String, rxBytes: UInt64, txBytes: UInt64, rxPackets: UInt64 = 0, txPackets: UInt64 = 0) {
        self.name = name; self.rxBytes = rxBytes; self.txBytes = txBytes; self.rxPackets = rxPackets; self.txPackets = txPackets
    }
}

public struct NetCounters: Codable, Sendable, Hashable {
    public var interfaces: [InterfaceCounters]
    public init(interfaces: [InterfaceCounters]) { self.interfaces = interfaces }
}

public struct TrafficWatch: Codable, Sendable, Hashable {
    public static let seconds = 30
    public var seconds: Int
    public var ports: [Int]
}

public struct InterfaceRate: Codable, Sendable, Hashable {
    public var name: String
    public var rxBytesPerSec: Double
    public var txBytesPerSec: Double
}

public struct PortTraffic: Codable, Sendable, Hashable {
    public var port: Int
    public var established: Int
    public var newPerSec: Double?
}

public struct TrafficSample: Codable, Sendable, Hashable {
    public var sampledAt: Date
    public var rxBytesPerSec: Double
    public var txBytesPerSec: Double
    public var rxPacketsPerSec: Double
    public var txPacketsPerSec: Double
    public var interfaces: [InterfaceRate]?
    public var acceptsPerSec: Double?
    public var listenDropsPerSec: Double?
    public var ports: [PortTraffic]?
    public var cpuPercent: Double?
    public var memUsedPercent: Double?
    public var load1: Double?
    public var conntrackCount: UInt64?
    public var conntrackMax: UInt64?

    public init(sampledAt: Date, rxBytesPerSec: Double, txBytesPerSec: Double, rxPacketsPerSec: Double = 0, txPacketsPerSec: Double = 0,
                acceptsPerSec: Double? = nil, ports: [PortTraffic]? = nil) {
        self.sampledAt = sampledAt; self.rxBytesPerSec = rxBytesPerSec; self.txBytesPerSec = txBytesPerSec
        self.rxPacketsPerSec = rxPacketsPerSec; self.txPacketsPerSec = txPacketsPerSec; self.acceptsPerSec = acceptsPerSec; self.ports = ports
    }
}

public struct MachineTraffic: Codable, Sendable, Hashable {
    public var machineId: String
    public var sample: TrafficSample
}

public struct TrafficWatchRequest: Codable, Sendable, Hashable {
    public var machineIds: [String]
    public var ports: [Int]
    public init(machineIds: [String], ports: [Int]) { self.machineIds = machineIds; self.ports = ports }
}

public struct TrafficWatchResponse: Codable, Sendable, Hashable {
    public var watching: [String]
    public var unavailable: [String: String]
    public var seconds: Int
}

public struct TrafficPoint: Codable, Sendable, Hashable {
    public var at: Date
    public var rxBytesPerSec: Double
    public var txBytesPerSec: Double
    public init(at: Date, rxBytesPerSec: Double, txBytesPerSec: Double) {
        self.at = at; self.rxBytesPerSec = rxBytesPerSec; self.txBytesPerSec = txBytesPerSec
    }
}

public struct TrafficHistory: Codable, Sendable, Hashable {
    public var machineId: String
    public var since: Date
    public var points: [TrafficPoint]
    public init(machineId: String, since: Date, points: [TrafficPoint]) {
        self.machineId = machineId; self.since = since; self.points = points
    }
}
