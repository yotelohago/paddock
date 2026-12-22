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
    public static let defaultRuleStates: Set<ServiceStateKind> = [.stopped, .failed, .removed]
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

public struct WatchFile: Codable, Sendable, Hashable { public var path: String }
public struct WatchPort: Codable, Sendable, Hashable { public var port: Int }

/// hub → agent: the services, paths and local ports to report in heartbeats.
public struct Watch: Codable, Sendable, Hashable {
    /// Look up the public IP and location (hub setting publicIPLookup).
    public var publicIP: Bool?
    public var services: [WatchService]
    public var files: [WatchFile]?
    public var ports: [WatchPort]?
}

/// A watched path (fileAge rules): seconds since it changed; a folder's newest entry.
public struct FileState: Codable, Sendable, Hashable, Identifiable {
    public var path: String
    public var exists: Bool
    public var ageSec: Int64?
    public var folder: Bool?
    public var error: String?
    public var id: String { path }
    public init(path: String, exists: Bool, ageSec: Int64? = nil, folder: Bool? = nil, error: String? = nil) {
        self.path = path; self.exists = exists; self.ageSec = ageSec; self.folder = folder; self.error = error
    }
}

/// A watched local TCP port (port rules).
public struct PortState: Codable, Sendable, Hashable, Identifiable {
    public var port: Int
    public var open: Bool
    public var latencyMs: Int64?
    public var id: Int { port }
    public init(port: Int, open: Bool, latencyMs: Int64? = nil) { self.port = port; self.open = open; self.latencyMs = latencyMs }
}
