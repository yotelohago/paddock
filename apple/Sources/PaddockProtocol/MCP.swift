import Foundation

// LLM access via MCP (SPEC §20): read-only, scoped mt_ tokens.

public enum MCPScope: String, CaseIterable, Codable, Sendable {
    case machinesRead = "machines:read"
    case inventoryRead = "inventory:read"
    case historyRead = "history:read"
    case commandsRead = "commands:read"
    case auditRead = "audit:read"
}

/// A token's description (never the token itself).
public struct MCPToken: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var scopes: [String]
    public var createdAt: Date
    public var expiresAt: Date
    public var lastUsedAt: Date?
    public var revokedAt: Date?

    public init(id: String, name: String, scopes: [String], createdAt: Date, expiresAt: Date, lastUsedAt: Date? = nil, revokedAt: Date? = nil) {
        self.id = id; self.name = name; self.scopes = scopes; self.createdAt = createdAt; self.expiresAt = expiresAt
        self.lastUsedAt = lastUsedAt; self.revokedAt = revokedAt
    }
}

/// POST /api/v1/mcp-tokens.
public struct MCPTokenRequest: Codable, Sendable, Hashable {
    public var name: String
    public var scopes: [String]
    public var expiresInDays: Int
    public init(name: String, scopes: [String], expiresInDays: Int) {
        self.name = name; self.scopes = scopes; self.expiresInDays = expiresInDays
    }
}

/// The create response: the only time the token is shown.
public struct MCPTokenCreated: Codable, Sendable, Hashable {
    public var token: String
    public var info: MCPToken
}
