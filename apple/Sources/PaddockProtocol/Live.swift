import Foundation

// Live mode: fast heartbeats while an app shows a machine's detail. Apps
// hold a lease with `POST /api/v1/live/watch`, renewed every
// `LiveWatch.renewSeconds`; the hub falls back after `LiveWatch.seconds`.

public enum LiveWatch {
    public static let seconds = 30
    public static let renewSeconds = 20
    public static let minIntervalSec = 2
    public static let maxIntervalSec = 5
    public static let defaultIntervalSec = 2
}

/// Hub → agent: heartbeat every `intervalSec` for `seconds` (0 stops).
public struct LiveHeartbeat: Codable, Sendable, Hashable {
    public var seconds: Int
    public var intervalSec: Int
    public init(seconds: Int, intervalSec: Int) { self.seconds = seconds; self.intervalSec = intervalSec }
}

public struct LiveWatchRequest: Codable, Sendable, Hashable {
    public var machineIds: [String]
    /// 2–5 s; nil means the hub's default (2 s).
    public var intervalSec: Int?
    public init(machineIds: [String], intervalSec: Int? = nil) { self.machineIds = machineIds; self.intervalSec = intervalSec }
}

public struct LiveWatchResponse: Codable, Sendable, Hashable {
    public var watching: [String]
    public var unavailable: [String: String]
    public var seconds: Int
    public var intervalSec: Int
    public init(watching: [String], unavailable: [String: String], seconds: Int, intervalSec: Int) {
        self.watching = watching; self.unavailable = unavailable; self.seconds = seconds; self.intervalSec = intervalSec
    }
}
