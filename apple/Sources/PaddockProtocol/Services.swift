import Foundation

// Service monitoring (SPEC C1): watching a service is an alarm rule on the
// "service" metric. See go/internal/protocol/services.go.

public enum ServiceStateKind: String, LenientStringEnum {
    case running, starting, stopping, stopped, failed, notResponding, removed
    /// Not a state: a rule option (its process changed in the last 5 minutes).
    case restarted
    case unknown
    public static var unknownCase: Self { .unknown }

    /// The states a service rule can fire on, in the order the editor shows them.
    public static let ruleStates: [ServiceStateKind] = [.stopped, .failed, .notResponding, .removed, .restarted, .starting, .stopping]
    /// What a new rule fires on.
    public static let defaultRuleStates: Set<ServiceStateKind> = [.stopped, .failed, .notResponding, .removed]
}

/// One entry of the inventory's service list.
public struct ServiceInfo: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var displayName: String?
    public var state: ServiceStateKind
    public var id: String { name }
    public init(name: String, displayName: String? = nil, state: ServiceStateKind) {
        self.name = name; self.displayName = displayName; self.state = state
    }
}

/// A watched service's latest state.
public struct ServiceState: Codable, Sendable, Hashable, Identifiable {
    public var name: String
    public var state: ServiceStateKind
    public var pid: Int?
    public var restartedAt: Date?
    public var idleSec: Int64?
    public var id: String { name }
    public init(name: String, state: ServiceStateKind, pid: Int? = nil, restartedAt: Date? = nil, idleSec: Int64? = nil) {
        self.name = name; self.state = state; self.pid = pid; self.restartedAt = restartedAt; self.idleSec = idleSec
    }
}

public struct WatchService: Codable, Sendable, Hashable {
    public var name: String
    public var stallSec: Int?
}

/// hub → agent: the services to report in heartbeats.
public struct Watch: Codable, Sendable, Hashable {
    public var services: [WatchService]
}
