import Foundation

// Load-test recordings (SPEC §23, M11): the hub records 1-second traffic
// samples while the user runs their own load tool; reports come from them.

public enum LoadTestLimits {
    public static let maxMachines = 20
    public static let maxMinutes = 120
    public static let defaultMinutes = 60
    public static let maxRunning = 3
    public static let maxNameLength = 80
    public static let maxNoteLength = 500
    public static let sustainSeconds = 30
    public static let saturateSeconds = 5
}

public struct LoadTestStartRequest: Codable, Sendable, Hashable {
    public var name: String
    public var note: String?
    public var machineIds: [String]
    public var port: Int
    public var maxMinutes: Int?
    public init(name: String, note: String? = nil, machineIds: [String], port: Int, maxMinutes: Int? = nil) {
        self.name = name; self.note = note; self.machineIds = machineIds; self.port = port; self.maxMinutes = maxMinutes
    }
}

public struct LoadTestMachine: Codable, Sendable, Hashable {
    public var id: String
    public var name: String
    public init(id: String, name: String) { self.id = id; self.name = name }
}

public struct LoadTest: Codable, Sendable, Hashable, Identifiable {
    public static let stopped = "stopped"
    public static let timeLimit = "timeLimit"
    public var id: String
    public var name: String
    public var note: String?
    public var port: Int
    public var machines: [LoadTestMachine]
    public var createdBy: String
    public var startedAt: Date
    public var endsBy: Date
    public var endedAt: Date?
    public var stopReason: String?
    public var recording: Bool
    public var samples: Int
    public init(id: String, name: String, note: String? = nil, port: Int, machines: [LoadTestMachine], createdBy: String,
                startedAt: Date, endsBy: Date, endedAt: Date? = nil, stopReason: String? = nil, recording: Bool, samples: Int) {
        self.id = id; self.name = name; self.note = note; self.port = port; self.machines = machines; self.createdBy = createdBy
        self.startedAt = startedAt; self.endsBy = endsBy; self.endedAt = endedAt; self.stopReason = stopReason
        self.recording = recording; self.samples = samples
    }
}

public struct LoadTestList: Codable, Sendable, Hashable {
    public var tests: [LoadTest]
}

public struct LoadTestChanged: Codable, Sendable, Hashable {
    public var test: LoadTest
    public var deleted: Bool?
}

public struct LoadTestPoint: Codable, Sendable, Hashable {
    public var at: Date
    public var newPerSec: Double?
    public var established: Int?
    public var acceptsPerSec: Double?
    public var listenDropsPerSec: Double?
    public var cpuPercent: Double?
    public var memUsedPercent: Double?
    public var load1: Double?
    public var conntrackCount: UInt64?
    public var conntrackMax: UInt64?
    public var rxBytesPerSec: Double
    public var txBytesPerSec: Double
    public init(at: Date, newPerSec: Double? = nil, established: Int? = nil, acceptsPerSec: Double? = nil, listenDropsPerSec: Double? = nil,
                cpuPercent: Double? = nil, memUsedPercent: Double? = nil, load1: Double? = nil, conntrackCount: UInt64? = nil, conntrackMax: UInt64? = nil,
                rxBytesPerSec: Double = 0, txBytesPerSec: Double = 0) {
        self.conntrackCount = conntrackCount; self.conntrackMax = conntrackMax
        self.at = at; self.newPerSec = newPerSec; self.established = established; self.acceptsPerSec = acceptsPerSec
        self.listenDropsPerSec = listenDropsPerSec; self.cpuPercent = cpuPercent; self.memUsedPercent = memUsedPercent
        self.load1 = load1; self.rxBytesPerSec = rxBytesPerSec; self.txBytesPerSec = txBytesPerSec
    }
}

public struct LoadTestSeries: Codable, Sendable, Hashable {
    public var machineId: String
    public var points: [LoadTestPoint]
}

public struct LoadTestSamples: Codable, Sendable, Hashable {
    public var testId: String
    public var series: [LoadTestSeries]
}

public struct LoadTestSaturation: Codable, Sendable, Hashable {
    public static let cpu = "cpu"
    public static let memory = "memory"
    public static let conntrack = "conntrack"
    public static let listenQueue = "listenQueue"
    public var limit: String
    public var at: Date
    public var newPerSec: Double?
    public var cpuPercent: Double?
    public var memUsedPercent: Double?
    public var conntrackMax: UInt64?
}

public struct LoadTestMachineReport: Codable, Sendable, Hashable, Identifiable {
    public static let ratePort = "port"
    public static let rateMachine = "machine"
    public var id: String { machineId }
    public var machineId: String
    public var name: String
    public var samples: Int
    public var rateSource: String?
    public var peakNewPerSec: Double?
    public var atPeak: LoadTestPoint?
    public var sustainedNewPerSec: Double?
    public var maxEstablished: Int?
    public var maxCpuPercent: Double?
    public var maxMemUsedPercent: Double?
    public var maxRxBytesPerSec: Double
    public var maxTxBytesPerSec: Double
    public var listenDrops: Double?
    public var saturation: LoadTestSaturation?
}

public struct LoadTestReport: Codable, Sendable, Hashable {
    public var test: LoadTest
    public var machines: [LoadTestMachineReport]
}
