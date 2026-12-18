import Foundation

// Alarm notification channels (SPEC §21): the hub sends alarms to ntfy,
// Pushover, a webhook or email. Secrets are write-only.

public enum NotifyChannelType: String, CaseIterable, Codable, Sendable {
    case ntfy, pushover, webhook, email
    public var title: String {
        switch self {
        case .ntfy: "ntfy"
        case .pushover: "Pushover"
        case .webhook: "Webhook (Slack, Teams, JSON)"
        case .email: "Email"
        }
    }
}

public struct NotifyChannel: Codable, Sendable, Hashable, Identifiable {
    public static let defaultNtfyServer = "https://ntfy.sh"
    public var id: String?
    public var name: String
    public var type: String
    public var enabled: Bool
    public var minSeverity: String
    public var resolved: Bool
    public var server: String?
    public var topic: String?
    public var format: String?
    public var smtpHost: String?
    public var smtpPort: Int?
    public var tls: String?
    public var username: String?
    public var from: String?
    public var to: [String]?
    // Write-only secrets (empty keeps the stored value).
    public var token: String?
    public var userKey: String?
    public var password: String?
    public var url: String?
    // Read-only.
    public var secretsSet: [String]?
    public var urlHint: String?
    public var lastSentAt: Date?
    public var lastError: String?

    public init(id: String? = nil, name: String, type: String, enabled: Bool = true, minSeverity: String = "warning", resolved: Bool = false) {
        self.id = id; self.name = name; self.type = type; self.enabled = enabled; self.minSeverity = minSeverity; self.resolved = resolved
    }

    public func hasSecret(_ field: String) -> Bool { secretsSet?.contains(field) == true }
}

public struct NotifySettings: Codable, Sendable, Hashable {
    public var channels: [NotifyChannel]
    public var available: Bool
    public init(channels: [NotifyChannel], available: Bool = true) { self.channels = channels; self.available = available }
}

public struct NotifyTestRequest: Codable, Sendable, Hashable {
    public var id: String
    public init(id: String) { self.id = id }
}

public struct NotifyTestResult: Codable, Sendable, Hashable {
    public var ok: Bool
    public var error: String?
}
