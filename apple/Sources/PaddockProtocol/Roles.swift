import Foundation

// Roles (SPEC §34.2). Mirrors go/internal/protocol/roles.go; both are checked
// against protocol/fixtures/roles/rights.json and keysets.json.
//
// A role lives on each entry of the signed admin key set. An absent role is
// owner (sets from before roles keep their meaning); a role this version
// doesn't know has no rights. Agents enforce commands, clients verify vault
// writes against the set, and the hub only derives its read scopes from it.

public enum AdminRole {
    public static let owner = "owner"
    public static let admin = "admin"
    public static let `operator` = "operator"
    public static let viewer = "viewer"
    public static let vaultReader = "vaultReader"
    /// SPEC §34.4: grants nothing by itself, the floor of a device limited to
    /// what its access grants. Verifiers too old to know it refuse the whole
    /// set, so a set that gives a key none waits until every agent on the hub
    /// enforces access (`KeySetRules.givesNone`, `AgentCapability.enforcesAccess`).
    public static let none = "none"

    /// Every built-in role, most powerful first.
    public static let all = [owner, admin, `operator`, viewer, vaultReader, none]

    /// nil (absent) is owner.
    public static func effective(_ role: String?) -> String { (role ?? "").isEmpty ? owner : role! }

    /// One of the built-in roles, or nil (owner).
    public static func isKnown(_ role: String?) -> Bool { all.contains(effective(role)) }
}

/// What a command can do to a machine.
public enum CommandClass {
    public static let read = "read"
    public static let actions = "actions"
    public static let destructive = "destructive"
    public static let shell = "shell"
    public static let all = [read, actions, destructive, shell]

    /// The class of a command (kind and args). Anything unknown is shell,
    /// so a new kind or action is never allowed by accident. Args with a key
    /// other than "action" that equals it case-insensitively are ambiguous
    /// (Go decodes struct fields case-insensitively): shell, like Go's
    /// `CommandAction`, and agents refuse to run them.
    public static func of(kind: String, args: [String: JSONValue]?) -> String {
        var action: String? {
            if let args, args.keys.contains(where: { $0 != "action" && $0.lowercased() == "action" }) { return nil }
            guard case .string(let a)? = args?["action"] else { return nil }
            return a
        }
        switch kind {
        case "refreshInventory": return read
        case "checkUpdates", "lockScreen", "noSleep", "wakeOnLan", "powerSettings": return actions
        case "installUpdates", "reboot", "shutdown", "killProcess", "setConfig", "resetConfig", "updateAgent": return destructive
        case "shell", "installSSHKey": return shell
        case "limaCtl":
            switch action {
            case "start", "restart": return actions
            case "stop": return destructive
            default: return shell
            }
        case "container":
            switch action {
            case "start", "restart", "imagePull", "composeUp", "composeRestart", "composePull": return actions
            case "stop", "kill", "remove", "imageRemove", "composeDown": return destructive
            default: return shell
            }
        default: return shell
        }
    }

    public static func of(_ batch: BatchPayload) -> String { of(kind: batch.kind.rawValue, args: batch.args) }
}

/// What the hub serves an admin token (derived by the hub from the role).
public enum HubScope {
    public static let fleet = "fleet"
    public static let alarms = "alarms"
    public static let history = "history"
    public static let activity = "activity"
    public static let vaultBlob = "vaultBlob"
    public static let vaultWrite = "vaultWrite"
    public static let operate = "operate"
    public static let manageHub = "manageHub"
    public static let manageAccess = "manageAccess"
    public static let all = [fleet, alarms, history, activity, vaultBlob, vaultWrite, operate, manageHub, manageAccess]
}

/// What one role may do.
public struct RoleRights: Codable, Sendable, Hashable {
    public var manageAccess: Bool
    public var commands: [String]
    public var vaultRead: Bool
    public var vaultWrite: Bool
    public var hubScopes: [String]

    public init(manageAccess: Bool, commands: [String], vaultRead: Bool, vaultWrite: Bool, hubScopes: [String]) {
        self.manageAccess = manageAccess; self.commands = commands; self.vaultRead = vaultRead; self.vaultWrite = vaultWrite; self.hubScopes = hubScopes
    }

    public static let none = RoleRights(manageAccess: false, commands: [], vaultRead: false, vaultWrite: false, hubScopes: [])

    private static let readScopes = [HubScope.fleet, HubScope.alarms, HubScope.history, HubScope.activity]

    /// THE table (mirrors Go; fixture roles/rights.json).
    public static let table: [String: RoleRights] = [
        AdminRole.owner: RoleRights(manageAccess: true, commands: CommandClass.all, vaultRead: true, vaultWrite: true, hubScopes: HubScope.all),
        AdminRole.admin: RoleRights(manageAccess: false, commands: CommandClass.all, vaultRead: true, vaultWrite: true,
                                    hubScopes: readScopes + [HubScope.vaultBlob, HubScope.vaultWrite, HubScope.operate, HubScope.manageHub]),
        AdminRole.operator: RoleRights(manageAccess: false, commands: [CommandClass.read, CommandClass.actions], vaultRead: true, vaultWrite: false,
                                       hubScopes: readScopes + [HubScope.vaultBlob, HubScope.operate]),
        AdminRole.viewer: RoleRights(manageAccess: false, commands: [CommandClass.read], vaultRead: false, vaultWrite: false, hubScopes: readScopes),
        AdminRole.vaultReader: RoleRights(manageAccess: false, commands: [], vaultRead: true, vaultWrite: false, hubScopes: [HubScope.vaultBlob]),
        AdminRole.none: RoleRights(manageAccess: false, commands: [], vaultRead: false, vaultWrite: false, hubScopes: []),
    ]

    /// nil is owner; an unknown role has no rights.
    public static func of(_ role: String?) -> RoleRights { table[AdminRole.effective(role)] ?? .none }

    public func allows(commandClass: String) -> Bool { commands.contains(commandClass) }
    public func allows(_ batch: BatchPayload) -> Bool { allows(commandClass: CommandClass.of(batch)) }
    public func has(scope: String) -> Bool { hubScopes.contains(scope) }

    /// Machine secrets (SPEC §26) need vault read and the destructive class.
    public static let secretDeliveryClass = CommandClass.destructive
    public var allowsSecretDelivery: Bool { vaultRead && allows(commandClass: Self.secretDeliveryClass) }
}

// MARK: - key set rules

public struct KeySetRuleError: Error, Equatable, Sendable, LocalizedError {
    public static let signerUnknown = "signerUnknown"
    public static let notAllowed = "notAllowed"
    public static let noOwner = "noOwner"
    public static let implicitOwner = "implicitOwner"
    public static let unknownRole = "unknownRole"
    public static let empty = "empty"
    public static let duplicateKey = "duplicateKey"

    public var code: String
    public var detail: String

    public var errorDescription: String? {
        switch code {
        case Self.notAllowed, Self.signerUnknown: "Only an owner can change admin devices (a device may only remove itself)."
        case Self.noOwner: "At least one owner must remain."
        case Self.implicitOwner: "This change would drop a device's role and make it an owner without saying so."
        case Self.unknownRole: "The key set has a role this version doesn't know (\(detail))."
        case Self.empty: "A key set can't be empty."
        default: "Invalid key set (\(code))."
        }
    }
}

public enum KeySetRules {
    /// The role rules every verifier applies (hub, agents, apps): the signer
    /// is in the current set; a signer that may manage access may sign any
    /// set keeping an owner; any other signer may only remove its own key
    /// (the current set minus it, nothing else changed); roles are known; a
    /// key that has a role only becomes owner by saying "owner".
    /// Signature, hub id and version are checked separately (KeySetVerifier).
    public static func check(current: [AdminKey], next: [AdminKey], signer: String) -> KeySetRuleError? {
        guard !next.isEmpty else { return KeySetRuleError(code: KeySetRuleError.empty, detail: "") }
        var seen = Set<String>()
        for k in next {
            guard seen.insert(k.keyId).inserted else { return KeySetRuleError(code: KeySetRuleError.duplicateKey, detail: String(k.keyId.prefix(8))) }
            guard AdminRole.isKnown(k.role) else { return KeySetRuleError(code: KeySetRuleError.unknownRole, detail: k.role ?? "") }
        }
        guard let signerKey = current.first(where: { $0.keyId == signer }) else {
            return KeySetRuleError(code: KeySetRuleError.signerUnknown, detail: String(signer.prefix(8)))
        }
        if !RoleRights.of(signerKey.role).manageAccess && !isOnlySelfRemoval(current: current, next: next, signer: signer) {
            return KeySetRuleError(code: KeySetRuleError.notAllowed, detail: "role \(AdminRole.effective(signerKey.role)) can only remove its own key")
        }
        let cur = Dictionary(current.map { ($0.keyId, $0) }, uniquingKeysWith: { a, _ in a })
        var owners = 0
        for k in next {
            if AdminRole.effective(k.role) == AdminRole.owner { owners += 1 }
            if let c = cur[k.keyId], AdminRole.effective(c.role) != AdminRole.owner, (k.role ?? "").isEmpty {
                return KeySetRuleError(code: KeySetRuleError.implicitOwner, detail: "\(k.keyId.prefix(8)) had role \(c.role!)")
            }
        }
        return owners == 0 ? KeySetRuleError(code: KeySetRuleError.noOwner, detail: "") : nil
    }

    static func isOnlySelfRemoval(current: [AdminKey], next: [AdminKey], signer: String) -> Bool {
        let want = current.filter { $0.keyId != signer }
        guard want.count == next.count else { return false }
        let byId = Dictionary(next.map { ($0.keyId, $0) }, uniquingKeysWith: { a, _ in a })
        return want.allSatisfy { k in
            guard let n = byId[k.keyId] else { return false }
            // Every other entry unchanged, its name included: a device that
            // leaves can't rename or re-key the others on its way out.
            return n.publicKey == k.publicKey && (n.deviceName ?? "") == (k.deviceName ?? "")
                && AdminRole.effective(n.role) == AdminRole.effective(k.role)
        }
    }

    /// A key's role in a set (nil: not in it).
    public static func role(of keyId: String, in keys: [AdminKey]) -> String? {
        keys.first { $0.keyId == keyId }.map { AdminRole.effective($0.role) }
    }
}

/// GET /api/v1/admin-devices/keysets?after=N.
public struct KeySets: Codable, Sendable, Hashable {
    public var keySets: [Signed]
    public init(keySets: [Signed]) { self.keySets = keySets }
}

/// The agentInstall capability of agents that enforce roles.
public enum AgentCapability {
    public static let roles = "roles"
}
