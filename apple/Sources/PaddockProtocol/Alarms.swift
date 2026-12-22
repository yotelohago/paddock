import Foundation

// Alarms (SPEC §21): rules evaluated on the hub. Metric, op, severity, state
// and kind stay plain strings on the wire so newer hubs never break older apps;
// `AlarmMetric` gives the known ones names and units.

public enum AlarmMetric: String, CaseIterable, Sendable {
    case offline, loadPerCore, memoryPressure, diskFreePercent, diskFreeGB, pendingUpdates
    /// A service is in one of the rule's states (rule has target + states).
    case service
    /// A path hasn't changed for longer than the threshold (seconds; target = path).
    case fileAge
    /// Nothing answers on a local TCP port (target = port).
    case port
    /// The hottest CPU sensor is above the threshold (degrees Celsius).
    case temperature

    /// Comparisons that make sense for the metric (the hub enforces the same list).
    public var ops: [String] {
        switch self {
        case .offline, .memoryPressure, .service, .port: [">="]
        case .fileAge: [">"]
        case .loadPerCore, .pendingUpdates, .temperature: [">", ">="]
        case .diskFreePercent, .diskFreeGB: ["<", "<="]
        }
    }

    public var range: ClosedRange<Double> {
        switch self {
        case .offline, .service, .port: 1...1
        case .fileAge: 60...2_592_000
        case .loadPerCore: 0...100
        case .memoryPressure: 1...2
        case .diskFreePercent: 0...100
        case .diskFreeGB: 0...1_000_000
        case .pendingUpdates: 0...10_000
        case .temperature: 30...130
        }
    }
}

public struct AlarmRule: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    /// nil: fleet default for every machine; set: this machine only.
    public var machineId: String?
    public var metric: String
    public var op: String
    public var threshold: Double
    public var forSec: Int
    public var severity: String
    public var enabled: Bool
    /// Service rules: the service, the states that fire, and the no-CPU time for notResponding.
    public var target: String?
    public var states: [String]?
    public var stallSec: Int?
    public var createdAt: Date
    public var updatedAt: Date

    public init(id: String, machineId: String?, metric: String, op: String, threshold: Double, forSec: Int, severity: String,
                enabled: Bool, target: String? = nil, states: [String]? = nil, stallSec: Int? = nil, createdAt: Date, updatedAt: Date) {
        self.id = id; self.machineId = machineId; self.metric = metric; self.op = op; self.threshold = threshold
        self.forSec = forSec; self.severity = severity; self.enabled = enabled; self.target = target; self.states = states
        self.stallSec = stallSec; self.createdAt = createdAt; self.updatedAt = updatedAt
    }

    public var request: AlarmRuleRequest {
        AlarmRuleRequest(machineId: machineId, metric: metric, op: op, threshold: threshold, forSec: forSec, severity: severity, enabled: enabled,
                         target: target, states: states, stallSec: stallSec)
    }
}

public struct AlarmRuleRequest: Codable, Sendable, Hashable {
    public var machineId: String?
    public var metric: String
    public var op: String
    public var threshold: Double
    public var forSec: Int
    public var severity: String
    public var enabled: Bool
    public var target: String?
    public var states: [String]?
    public var stallSec: Int?

    public init(machineId: String?, metric: String, op: String, threshold: Double, forSec: Int, severity: String, enabled: Bool,
                target: String? = nil, states: [String]? = nil, stallSec: Int? = nil) {
        self.machineId = machineId; self.metric = metric; self.op = op; self.threshold = threshold
        self.forSec = forSec; self.severity = severity; self.enabled = enabled
        self.target = target; self.states = states; self.stallSec = stallSec
    }
}

/// A pending or firing alarm.
public struct Alarm: Codable, Sendable, Hashable, Identifiable {
    public var ruleId: String
    public var machineId: String
    public var metric: String
    public var op: String
    public var threshold: Double
    public var severity: String
    /// Service rules: the service.
    public var target: String?
    /// pending | firing
    public var state: String
    public var value: Double?
    public var since: Date
    public var firedAt: Date?
    public var clearingSince: Date?
    public var acknowledgedAt: Date?
    public var acknowledgedBy: String?
    public var snoozedUntil: Date?

    public var id: String { ruleId + "/" + machineId }
    public var isFiring: Bool { state == "firing" }
    public var isCritical: Bool { severity == "critical" }
    /// Firing and not acknowledged or snoozed: counts toward badges and notifications.
    public func needsAttention(now: Date = Date()) -> Bool {
        isFiring && acknowledgedAt == nil && !(snoozedUntil.map { $0 > now } ?? false)
    }

    public init(ruleId: String, machineId: String, metric: String, op: String, threshold: Double, severity: String, target: String? = nil, state: String,
                value: Double? = nil, since: Date, firedAt: Date? = nil, clearingSince: Date? = nil, acknowledgedAt: Date? = nil,
                acknowledgedBy: String? = nil, snoozedUntil: Date? = nil) {
        self.ruleId = ruleId; self.machineId = machineId; self.metric = metric; self.op = op; self.threshold = threshold
        self.severity = severity; self.target = target; self.state = state; self.value = value; self.since = since; self.firedAt = firedAt
        self.clearingSince = clearingSince; self.acknowledgedAt = acknowledgedAt; self.acknowledgedBy = acknowledgedBy; self.snoozedUntil = snoozedUntil
    }
}

/// alarm.changed: `alarm` nil means it cleared.
public struct AlarmChange: Codable, Sendable, Hashable {
    public var ruleId: String
    public var machineId: String
    public var alarm: Alarm?

    public init(ruleId: String, machineId: String, alarm: Alarm?) {
        self.ruleId = ruleId; self.machineId = machineId; self.alarm = alarm
    }
}

public struct AlarmActionRequest: Codable, Sendable, Hashable {
    public var ruleId: String
    public var machineId: String
    /// Snooze only: until when; nil unsnoozes.
    public var until: Date?

    public init(ruleId: String, machineId: String, until: Date? = nil) {
        self.ruleId = ruleId; self.machineId = machineId; self.until = until
    }
}

public struct AlarmEvent: Codable, Sendable, Hashable, Identifiable {
    public var id: Int64
    public var ruleId: String
    public var machineId: String
    /// fired | resolved | acknowledged | snoozed
    public var kind: String
    public var at: Date
    public var metric: String
    public var severity: String
    public var value: Double?
    public var actor: String?
}
