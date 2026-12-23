import Foundation

// No Sleep (SPEC §31): an admin keeps a machine from sleeping or idle
// powering-off. The agent holds the OS's own stay-awake request while the
// session lasts (macOS power assertion, Linux logind inhibitor, Windows
// power request).

/// Args of a signed noSleep command (noSleepArgs.schema.json).
public struct NoSleepArgs: Codable, Sendable, Hashable {
    /// false ends the session.
    public var enabled: Bool
    /// When the session ends by itself; nil: until turned off.
    public var until: Date?
    /// Keep the display on too (macOS, Windows).
    public var display: Bool?
    /// Stay awake with the lid closed (macOS, Linux).
    public var lid: Bool?

    public init(enabled: Bool, until: Date? = nil, display: Bool? = nil, lid: Bool? = nil) {
        self.enabled = enabled; self.until = until; self.display = display; self.lid = lid
    }

    /// Ends the session.
    public static let off = NoSleepArgs(enabled: false)
}

/// A machine's No Sleep session, from its latest heartbeat (nil from older agents).
public struct NoSleepStatus: Codable, Sendable, Hashable {
    public var supported: Bool
    public var reason: String?
    public var active: Bool
    public var until: Date?
    public var display: Bool?
    public var lid: Bool?
    public var since: Date?
    /// On, but the OS refused part of it.
    public var error: String?
    /// "display", "lid": what this machine can honour.
    public var options: [String]?
    /// The OS's idle-sleep timer in minutes (0: never; nil: unknown).
    public var sleepAfterMin: Int?
    /// Linux logind IdleAction (suspend, poweroff…).
    public var idleAction: String?
    /// Start up automatically after a power failure (nil from older agents).
    public var autoRestart: AutoRestartStatus?

    public init(supported: Bool, reason: String? = nil, active: Bool, until: Date? = nil, display: Bool? = nil, lid: Bool? = nil,
                since: Date? = nil, error: String? = nil, options: [String]? = nil, sleepAfterMin: Int? = nil, idleAction: String? = nil,
                autoRestart: AutoRestartStatus? = nil) {
        self.supported = supported; self.reason = reason; self.active = active; self.until = until; self.display = display
        self.lid = lid; self.since = since; self.error = error; self.options = options; self.sleepAfterMin = sleepAfterMin
        self.idleAction = idleAction; self.autoRestart = autoRestart
    }

    public var canKeepDisplayOn: Bool { options?.contains("display") ?? false }
    public var canStayAwakeWithLidClosed: Bool { options?.contains("lid") ?? false }
}

/// Args of a signed powerSettings command (powerSettingsArgs.schema.json):
/// persistent machine settings, not part of a No Sleep session.
public struct PowerSettingsArgs: Codable, Sendable, Hashable {
    /// Start up automatically after a power failure.
    public var autoRestart: Bool

    public init(autoRestart: Bool) { self.autoRestart = autoRestart }
}

/// Whether a machine starts by itself when power comes back (heartbeat
/// noSleep.autoRestart), and whether its agent can change that.
public struct AutoRestartStatus: Codable, Sendable, Hashable {
    /// A powerSettings command can change it here (desktop Macs).
    public var supported: Bool
    /// Starts when power returns (false where unknown: reason firmware).
    public var on: Bool
    /// Why it can't be changed: a `Reason` raw value or an error's text.
    public var reason: String?

    public init(supported: Bool, on: Bool, reason: String? = nil) {
        self.supported = supported; self.on = on; self.reason = reason
    }

    /// The reasons agents send (anything else is an error's text).
    public enum Reason: String, Sendable, CaseIterable {
        /// Set in the BIOS/UEFI (Restore on AC power loss): Windows, Linux PCs.
        case firmware
        /// The board starts whenever it gets power (Raspberry Pi and most single-board computers).
        case always
        /// No such setting (Mac laptops, containers).
        case notSupported
        /// A read-only agent: it can't change the machine.
        case readOnly
    }

    /// `reason` as a known reason (nil for none or an error's text).
    public var knownReason: Reason? { reason.flatMap(Reason.init(rawValue:)) }
}
