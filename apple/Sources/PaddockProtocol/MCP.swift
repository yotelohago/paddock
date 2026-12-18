import Foundation

// LLM access via MCP (SPEC §20): scoped mt_ tokens. All scopes are read-only
// except commands:propose, which only creates proposals an admin signs.

public enum MCPScope: String, CaseIterable, Codable, Sendable {
    case machinesRead = "machines:read"
    case inventoryRead = "inventory:read"
    case historyRead = "history:read"
    case commandsRead = "commands:read"
    case auditRead = "audit:read"
    case commandsPropose = "commands:propose"
}

/// A token's description (never the token itself).
/// What a token can hide from the LLM: each value becomes a stable pseudonym.
public enum MCPRedaction: String, CaseIterable, Sendable {
    case hostnames, ips, usernames
    public var title: String {
        switch self {
        case .hostnames: "Hostnames"
        case .ips: "IP addresses"
        case .usernames: "Usernames"
        }
    }
}

public struct MCPToken: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var scopes: [String]
    public var createdAt: Date
    public var expiresAt: Date
    public var lastUsedAt: Date?
    public var revokedAt: Date?
    /// What the LLM sees only as pseudonyms (MCPRedaction raw values).
    public var redact: [String]?

    public init(id: String, name: String, scopes: [String], createdAt: Date, expiresAt: Date, lastUsedAt: Date? = nil, revokedAt: Date? = nil,
                redact: [String]? = nil) {
        self.id = id; self.name = name; self.scopes = scopes; self.createdAt = createdAt; self.expiresAt = expiresAt
        self.lastUsedAt = lastUsedAt; self.revokedAt = revokedAt; self.redact = redact
    }
}

/// POST /api/v1/mcp-tokens.
public struct MCPTokenRequest: Codable, Sendable, Hashable {
    public var name: String
    public var scopes: [String]
    public var expiresInDays: Int
    public var redact: [String]?
    public init(name: String, scopes: [String], expiresInDays: Int, redact: [String]? = nil) {
        self.name = name; self.scopes = scopes; self.expiresInDays = expiresInDays; self.redact = redact
    }
}

/// The create response: the only time the token is shown.
public struct MCPTokenCreated: Codable, Sendable, Hashable {
    public var token: String
    public var info: MCPToken
}

/// A command an MCP client proposed. `reason` was written by an LLM: show it
/// as untrusted text. Approving is signing a batch with `proposalId`.
public struct Proposal: Codable, Sendable, Hashable, Identifiable {
    public static let pending = "pending", approved = "approved", rejected = "rejected", expired = "expired"
    /// Kinds an MCP client may propose (the hub enforces it too).
    public static let kinds: [CommandKind] = [.shell, .refreshInventory, .checkUpdates, .installUpdates, .reboot, .shutdown, .lockScreen]

    public var id: String
    public var tokenId: String
    public var tokenName: String
    public var machineIds: [String]
    public var kind: String
    public var args: [String: JSONValue]
    public var runAs: String
    public var timeoutSec: Int
    public var reason: String
    public var status: String
    public var createdAt: Date
    public var expiresAt: Date
    public var decidedAt: Date?
    public var decidedBy: String?
    public var batchId: String?
    public var note: String?

    public init(id: String, tokenId: String, tokenName: String, machineIds: [String], kind: String, args: [String: JSONValue],
                runAs: String, timeoutSec: Int, reason: String, status: String, createdAt: Date, expiresAt: Date,
                decidedAt: Date? = nil, decidedBy: String? = nil, batchId: String? = nil, note: String? = nil) {
        self.id = id; self.tokenId = tokenId; self.tokenName = tokenName; self.machineIds = machineIds; self.kind = kind
        self.args = args; self.runAs = runAs; self.timeoutSec = timeoutSec; self.reason = reason; self.status = status
        self.createdAt = createdAt; self.expiresAt = expiresAt; self.decidedAt = decidedAt; self.decidedBy = decidedBy
        self.batchId = batchId; self.note = note
    }

    /// nil for a kind this app doesn't know (or that can't be proposed).
    public var commandKind: CommandKind? { CommandKind(rawValue: kind).flatMap { Self.kinds.contains($0) ? $0 : nil } }
    public var isPending: Bool { status == Self.pending }
}

/// POST /api/v1/proposals/{id}/reject.
public struct ProposalRejection: Codable, Sendable, Hashable {
    public var note: String?
    public init(note: String?) { self.note = note }
}
