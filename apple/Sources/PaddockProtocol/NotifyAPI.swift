import Foundation

// Notification API: scripts send messages through the hub's notification
// channels with POST /api/v1/notify and a notify-only token (nt_…), created
// by an admin (POST /api/v1/notify-tokens; the response is an
// MCPTokenCreated whose scopes are ["notify"]).

public enum NotifyPriority: String, CaseIterable, Codable, Sendable {
    case low, normal, high, critical
    public var title: String { rawValue.capitalized }
}

/// POST /api/v1/notify (and the admin's POST /api/v1/notifications/test).
public struct NotifyRequest: Codable, Sendable, Hashable {
    public static let maxTitle = 200
    public static let maxMessage = 4000
    public var title: String
    /// Plain text or Markdown.
    public var message: String
    public var priority: String?
    public var machineId: String?
    public var group: String?
    public init(title: String, message: String, priority: String? = nil, machineId: String? = nil, group: String? = nil) {
        self.title = title; self.message = message; self.priority = priority; self.machineId = machineId; self.group = group
    }
}

public struct NotifyResponse: Codable, Sendable, Hashable {
    public var id: String
    /// Channels it was queued for (0: none enabled for it; the apps still show it).
    public var channels: Int
    public var at: Date
}

/// A message sent through the API (GET /api/v1/notifications, notification.posted).
/// Named so it doesn't collide with Foundation's Notification.
public struct PostedNotification: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var at: Date
    public var title: String
    public var message: String
    public var priority: String
    public var machineId: String?
    public var machineName: String?
    public var group: String?
    public var tokenId: String?
    public var tokenName: String
    public init(id: String, at: Date, title: String, message: String, priority: String, machineId: String? = nil, machineName: String? = nil,
                group: String? = nil, tokenId: String? = nil, tokenName: String) {
        self.id = id; self.at = at; self.title = title; self.message = message; self.priority = priority; self.machineId = machineId
        self.machineName = machineName; self.group = group; self.tokenId = tokenId; self.tokenName = tokenName
    }
}

/// POST /api/v1/notify-tokens.
public struct NotifyTokenRequest: Codable, Sendable, Hashable {
    public static let maxDays = 3650
    /// The single scope of a notification token (the MCP endpoint refuses it).
    public static let scope = "notify"
    public var name: String
    public var expiresInDays: Int
    public init(name: String, expiresInDays: Int) { self.name = name; self.expiresInDays = expiresInDays }
}
