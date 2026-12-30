import Foundation

// Per-feature access (SPEC §34.4). Mirrors go/internal/protocol/access.go;
// both are checked against protocol/fixtures/roles/rights.json,
// access-eval.json and access-keysets.json.
//
// A key's access is a list of grants (permissions plus a scope: machines,
// SSH logins, vault folders) in the signed key set, next to its role. Roles
// are presets of grants: a key with only a role has exactly its preset and
// behaves as before access existed. `role` must stay a preset fully
// contained in the key's access (roleExceedsAccess), so verifiers too old
// for access give a customised key less, never more. Unknown permission
// names are ignored (grants only add); unknown roles are refused.

public enum AccessPermission {
    public static let fleetView = "fleet.view"
    public static let historyView = "history.view"
    public static let activityView = "activity.view"
    public static let fleetOperate = "fleet.operate"
    public static let alarmsView = "alarms.view"
    public static let alarmsHandle = "alarms.handle"
    public static let cmdRefresh = "cmd.refresh"
    public static let cmdUpdatesCheck = "cmd.updates.check"
    public static let cmdUpdatesInstall = "cmd.updates.install"
    public static let cmdSession = "cmd.session"
    public static let cmdPower = "cmd.power"
    public static let cmdServicesStart = "cmd.services.start"
    public static let cmdServicesStop = "cmd.services.stop"
    public static let cmdProcessesKill = "cmd.processes.kill"
    public static let cmdAgent = "cmd.agent"
    public static let cmdSecrets = "cmd.secrets"
    public static let cmdShell = "cmd.shell"
    public static let sshTerminal = "ssh.terminal"
    public static let sshFilesRead = "ssh.files.read"
    public static let sshFilesWrite = "ssh.files.write"
    public static let sshForward = "ssh.forward"
    public static let sshForwardRemote = "ssh.forward.remote"
    public static let sshBrowse = "ssh.browse"
    public static let sshDesktop = "ssh.desktop"
    public static let vaultRead = "vault.read"
    public static let vaultWrite = "vault.write"
    public static let hubSettings = "hub.settings"
    public static let hubMachines = "hub.machines"
    public static let tokensMCP = "tokens.mcp"
    public static let tokensNotify = "tokens.notify"
    /// Owners only: tied to role owner, so verifiers too old for access agree.
    public static let accessManage = "access.manage"

    /// What scopes a permission (`AccessPermissionInfo.scope`; none: hub-wide).
    public static let byMachines = "machines", byLogins = "logins", byFolders = "folders"

    /// Every permission, in the Access tab's order.
    public static let all: [AccessPermissionInfo] = {
        let m = [byMachines], ml = [byMachines, byLogins], f = [byFolders], h: [String] = []
        func p(_ n: String, _ s: String, _ sc: [String], _ e: String, _ c: String? = nil) -> AccessPermissionInfo {
            AccessPermissionInfo(name: n, section: s, scope: sc, enforcedBy: e, class: c)
        }
        return [
            p(fleetView, "fleet", m, "hub"), p(historyView, "fleet", m, "hub"), p(activityView, "fleet", m, "hub"),
            p(fleetOperate, "fleet", m, "hub"), p(alarmsView, "alarms", m, "hub"), p(alarmsHandle, "alarms", m, "hub"),
            p(cmdRefresh, "commands", m, "agent", CommandClass.read), p(cmdUpdatesCheck, "commands", m, "agent", CommandClass.actions),
            p(cmdUpdatesInstall, "commands", m, "agent", CommandClass.destructive), p(cmdSession, "commands", m, "agent", CommandClass.actions),
            p(cmdPower, "commands", m, "agent", CommandClass.destructive), p(cmdServicesStart, "commands", m, "agent", CommandClass.actions),
            p(cmdServicesStop, "commands", m, "agent", CommandClass.destructive), p(cmdProcessesKill, "commands", m, "agent", CommandClass.destructive),
            p(cmdAgent, "commands", m, "agent", CommandClass.destructive), p(cmdSecrets, "commands", m, "agent", CommandClass.destructive),
            p(cmdShell, "commands", m, "agent", CommandClass.shell),
            p(sshTerminal, "terminal", ml, "app"), p(sshFilesRead, "files", ml, "app"), p(sshFilesWrite, "files", ml, "app"),
            p(sshForward, "forwarding", ml, "app"), p(sshForwardRemote, "forwarding", ml, "app"), p(sshBrowse, "browse", ml, "app"),
            p(sshDesktop, "desktop", ml, "app"),
            p(vaultRead, "vault", f, "vault"), p(vaultWrite, "vault", f, "signatures"),
            p(hubSettings, "hub", h, "hub"), p(hubMachines, "hub", h, "hub"), p(tokensMCP, "tokens", h, "hub"), p(tokensNotify, "tokens", h, "hub"),
            p(accessManage, "access", h, "signatures"),
        ]
    }()

    static let index: [String: AccessPermissionInfo] = Dictionary(all.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })

    /// A permission this version knows (nil: from a newer app, ignored).
    public static func named(_ name: String) -> AccessPermissionInfo? { index[name] }

    /// The hub scope a permission gives a device's token (nil: none; agents
    /// and sshd enforce commands and SSH).
    public static let hubScopeOf: [String: String] = [
        fleetView: HubScope.fleet, historyView: HubScope.history, activityView: HubScope.activity, fleetOperate: HubScope.operate,
        alarmsView: HubScope.alarms, alarmsHandle: HubScope.operate, vaultRead: HubScope.vaultBlob, vaultWrite: HubScope.vaultWrite,
        hubSettings: HubScope.manageHub, hubMachines: HubScope.manageHub, tokensMCP: HubScope.manageHub, tokensNotify: HubScope.manageHub,
        accessManage: HubScope.manageAccess,
    ]

    /// The permission a command needs (container and limaCtl by action, read
    /// as `CommandClass.of` reads it). Anything unknown or ambiguous: cmd.shell.
    public static func of(kind: String, args: [String: JSONValue]?) -> String {
        switch kind {
        case "refreshInventory": return cmdRefresh
        case "checkUpdates": return cmdUpdatesCheck
        case "installUpdates": return cmdUpdatesInstall
        case "lockScreen", "noSleep", "powerSettings", "wakeOnLan": return cmdSession
        case "reboot", "shutdown": return cmdPower
        case "killProcess": return cmdProcessesKill
        case "setConfig", "resetConfig", "updateAgent": return cmdAgent
        case "shell", "installSSHKey": return cmdShell
        case "limaCtl", "container":
            if let args, args.keys.contains(where: { $0 != "action" && $0.lowercased() == "action" }) { return cmdShell }
            let action: String
            switch args?["action"] {
            case nil: action = ""
            case .string(let a)?: action = a
            default: return cmdShell
            }
            return actionPermission[kind]?[action] ?? cmdShell
        default: return cmdShell
        }
    }

    public static func of(_ batch: BatchPayload) -> String { of(kind: batch.kind.rawValue, args: batch.args) }

    static let actionPermission: [String: [String: String]] = [
        "limaCtl": ["start": cmdServicesStart, "restart": cmdServicesStart, "stop": cmdServicesStop],
        "container": ["start": cmdServicesStart, "restart": cmdServicesStart, "imagePull": cmdServicesStart, "composeUp": cmdServicesStart,
                      "composeRestart": cmdServicesStart, "composePull": cmdServicesStart, "stop": cmdServicesStop, "kill": cmdServicesStop,
                      "remove": cmdServicesStop, "imageRemove": cmdServicesStop, "composeDown": cmdServicesStop, "run": cmdShell],
    ]

    /// Machine secrets need this on the machine, and vault.read.
    public static let secretDelivery = cmdSecrets

    // Presets: each role as one grant on all machines, logins and folders
    // not limited. They reproduce `RoleRights.table` exactly (fixture test).
    static let presetPerms: [String: [String]] = {
        let viewer = [fleetView, historyView, activityView, alarmsView, cmdRefresh]
        let ops = [alarmsHandle, fleetOperate, cmdUpdatesCheck, cmdSession, cmdServicesStart]
        let admin = [cmdUpdatesInstall, cmdPower, cmdServicesStop, cmdProcessesKill, cmdAgent, cmdSecrets, cmdShell]
        let ssh = [sshTerminal, sshFilesRead, sshFilesWrite, sshForward, sshForwardRemote, sshBrowse, sshDesktop]
        let hub = [hubSettings, hubMachines, tokensMCP, tokensNotify]
        func ordered(_ names: [String]) -> [String] { all.map(\.name).filter(names.contains) }
        return [
            AdminRole.owner: ordered(viewer + ops + admin + ssh + [vaultRead, vaultWrite] + hub + [accessManage]),
            AdminRole.admin: ordered(viewer + ops + admin + ssh + [vaultRead, vaultWrite] + hub),
            AdminRole.operator: ordered(viewer + ops + ssh + [vaultRead]),
            AdminRole.viewer: ordered(viewer),
            AdminRole.vaultReader: ordered(ssh + [vaultRead]),
            // None: no grant at all, contained in every access.
            AdminRole.none: [],
        ]
    }()

    /// A role's grants (nil is owner; nil for a role this version doesn't
    /// know; none: no grant, an empty list).
    public static func preset(_ role: String?) -> [AccessGrant]? {
        presetPerms[AdminRole.effective(role)].map { $0.isEmpty ? [] : [AccessGrant(allow: $0, machines: .all)] }
    }
}

/// One permission's description (rights.json `permissions`).
public struct AccessPermissionInfo: Codable, Sendable, Hashable {
    public var name: String
    /// The Access tab section: fleet, alarms, commands, terminal, files, forwarding, browse, desktop, vault, hub, tokens, access.
    public var section: String
    /// machines, logins, folders; empty: hub-wide.
    public var scope: [String]
    /// hub, agent, app (nothing stops a modified app), vault, signatures.
    public var enforcedBy: String
    /// Commands: the class bundle it belongs to in the picker.
    public var `class`: String?

    public func scoped(by s: String) -> Bool { scope.contains(s) }
}

/// One grant: permissions plus their scope. Logins limit only ssh.*, folders
/// only vault.*; nil means not limited (a present list names at least one).
public struct AccessGrant: Codable, Sendable, Hashable {
    public var allow: [String]
    public var machines: AccessMachines
    public var logins: [String]?
    public var folders: [String]?

    public init(allow: [String], machines: AccessMachines, logins: [String]? = nil, folders: [String]? = nil) {
        self.allow = allow; self.machines = machines; self.logins = logins; self.folders = folders
    }
}

/// A grant's machines: "all" (new ones too), or signed groups and agent ids.
public enum AccessMachines: Codable, Sendable, Hashable {
    case all
    case some(groups: [String], ids: [String])

    enum Keys: String, CodingKey { case groups, ids }

    public init(from decoder: Decoder) throws {
        if let c = try? decoder.singleValueContainer(), let s = try? c.decode(String.self) {
            guard s == "all" else { throw DecodingError.dataCorruptedError(in: c, debugDescription: "machines: \"\(s)\" (want \"all\" or an object)") }
            self = .all
            return
        }
        let c = try decoder.container(keyedBy: Keys.self)
        self = .some(groups: try c.decodeIfPresent([String].self, forKey: .groups) ?? [], ids: try c.decodeIfPresent([String].self, forKey: .ids) ?? [])
    }

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .all:
            var c = encoder.singleValueContainer()
            try c.encode("all")
        case .some(let groups, let ids):
            var c = encoder.container(keyedBy: Keys.self)
            if !groups.isEmpty { try c.encode(groups, forKey: .groups) }
            if !ids.isEmpty { try c.encode(ids, forKey: .ids) }
        }
    }

    public var isAll: Bool { self == .all }
    public var groups: [String] { if case .some(let g, _) = self { g } else { [] } }
    public var ids: [String] { if case .some(_, let i) = self { i } else { [] } }
}

/// A signed, named list of machines (agent ids), edited only by owners.
public struct AccessGroup: Codable, Sendable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var machines: [String]

    public init(id: String, name: String, machines: [String]) { self.id = id; self.name = name; self.machines = machines }
}

/// The machines a permission or hub scope reaches.
public struct AccessMachineSet: Sendable, Hashable {
    public var all: Bool
    public var ids: Set<String>

    public static let none = AccessMachineSet(all: false, ids: [])
    public func contains(_ id: String) -> Bool { all || ids.contains(id) }
    public var isEmpty: Bool { !all && ids.isEmpty }
}

/// Whether a key may do something, and why not.
public enum AccessDecision: Sendable, Hashable {
    case allowed
    /// "role" (a key without access: its role doesn't have it), "access", "unknownKey".
    case denied(String)

    public var isAllowed: Bool { self == .allowed }
    public var reason: String? { if case .denied(let r) = self { r } else { nil } }

    public static let role = "role", access = "access", unknownKey = "unknownKey"
}

/// What one key may do: its role and, when customised, its grants, with the
/// groups of its key set.
public struct KeyAccess: Sendable, Hashable {
    public var role: String?
    /// nil: the role's preset.
    public var access: [AccessGrant]?
    public var groups: [AccessGroup]

    public init(role: String?, access: [AccessGrant]?, groups: [AccessGroup] = []) {
        self.role = role; self.access = access; self.groups = groups
    }

    /// A key in a set (nil: not in it).
    public static func of(_ keyId: String, in keys: [AdminKey], groups: [AccessGroup]? = nil) -> KeyAccess? {
        keys.first { $0.keyId == keyId }.map { KeyAccess(role: $0.role, access: $0.access, groups: groups ?? []) }
    }

    /// The key has access beyond its role's preset.
    public var isCustomised: Bool { access != nil }
    /// Its access, or its role's preset.
    public var grants: [AccessGrant] { access ?? AccessPermission.preset(role) ?? [] }
    /// May sign any key set: tied to role owner.
    public var manageAccess: Bool { RoleRights.of(role).manageAccess }

    func covers(_ s: AccessMachines, _ machine: String?) -> Bool {
        if s.isAll { return true }
        guard let machine, !machine.isEmpty else { return false }
        if s.ids.contains(machine) { return true }
        return groups.contains { s.groups.contains($0.id) && $0.machines.contains(machine) }
    }

    func granted(_ g: AccessGrant, _ perm: String) -> Bool {
        guard AccessPermission.index[perm] != nil, g.allow.contains(perm) else { return false }
        return perm != AccessPermission.accessManage || manageAccess
    }

    /// May the key use `perm` on `machine`? Machine-scoped permissions need a
    /// machine; the others ignore it. Logins and folders aren't looked at yet.
    public func allows(_ perm: String, on machine: String? = nil) -> AccessDecision {
        guard let access else {
            return AccessPermission.presetPerms[AdminRole.effective(role)]?.contains(perm) == true ? .allowed : .denied(AccessDecision.role)
        }
        guard let p = AccessPermission.index[perm] else { return .denied(AccessDecision.access) }
        let ok = access.contains { granted($0, perm) && (!p.scoped(by: AccessPermission.byMachines) || covers($0.machines, machine)) }
        return ok ? .allowed : .denied(AccessDecision.access)
    }

    /// May the key run this command on `machine`? Without access exactly as
    /// before (the role's classes); with it by the kind's permission there.
    public func allowsCommand(kind: String, args: [String: JSONValue]?, on machine: String) -> AccessDecision {
        guard access != nil else {
            return RoleRights.of(role).allows(commandClass: CommandClass.of(kind: kind, args: args)) ? .allowed : .denied(AccessDecision.role)
        }
        return allows(AccessPermission.of(kind: kind, args: args), on: machine)
    }

    public func allows(_ batch: BatchPayload, on machine: String) -> AccessDecision {
        allowsCommand(kind: batch.kind.rawValue, args: batch.args, on: machine)
    }

    /// Machine secrets: cmd.secrets on the machine, and vault.read.
    public func allowsSecretDelivery(on machine: String) -> AccessDecision {
        guard access != nil else { return RoleRights.of(role).allowsSecretDelivery ? .allowed : .denied(AccessDecision.role) }
        let d = allows(AccessPermission.secretDelivery, on: machine)
        return d.isAllowed ? allows(AccessPermission.vaultRead) : d
    }

    /// Where the key has `perm` (all machines for a hub-wide one it has).
    public func machines(for perm: String) -> AccessMachineSet {
        guard let p = AccessPermission.index[perm] else { return .none }
        var out = AccessMachineSet.none
        for g in grants where granted(g, perm) { add(&out, p, g) }
        return out
    }

    func add(_ out: inout AccessMachineSet, _ p: AccessPermissionInfo, _ g: AccessGrant) {
        if !p.scoped(by: AccessPermission.byMachines) || g.machines.isAll { out.all = true; return }
        out.ids.formUnion(g.machines.ids)
        for grp in groups where g.machines.groups.contains(grp.id) { out.ids.formUnion(grp.machines) }
    }

    /// The hub scopes the key's tokens get (without access, the role's).
    public var hubScopes: [String] {
        guard let access else { return RoleRights.of(role).hubScopes }
        return HubScope.all.filter { sc in access.contains { g in g.allow.contains { AccessPermission.hubScopeOf[$0] == sc && granted(g, $0) } } }
    }

    /// The machines whose data the hub serves under a hub scope.
    public func scopeMachines(_ scope: String) -> AccessMachineSet {
        var out = AccessMachineSet.none
        for g in grants {
            for name in g.allow where AccessPermission.hubScopeOf[name] == scope && granted(g, name) {
                if let p = AccessPermission.index[name] { add(&out, p, g) }
            }
        }
        return out
    }

    /// Its access with groups replaced by their members (what the hub stores).
    public var resolved: [AccessGrant]? {
        access.map { grants in
            grants.map { g in
                var r = g
                if !g.machines.isAll {
                    var ids = g.machines.ids
                    for grp in groups where g.machines.groups.contains(grp.id) { ids += grp.machines }
                    r.machines = .some(groups: [], ids: Array(Set(ids)).sorted())
                }
                return r
            }
        }
    }
}

// MARK: - key set rules

extension KeySetRuleError {
    public static let badAccess = "badAccess"
    public static let unknownGroup = "unknownGroup"
    public static let duplicateGroup = "duplicateGroup"
    public static let roleExceedsAccess = "roleExceedsAccess"
}

extension KeySetRules {
    /// Every key set rule (as Go's `CheckKeySet`): the role rules, then a
    /// signer that can't manage access (it may only remove itself) leaves
    /// every other key's access and the groups as they were (notAllowed),
    /// then `checkAccess`.
    public static func check(current: [AdminKey], currentGroups: [AccessGroup]?, next: [AdminKey], nextGroups: [AccessGroup]?,
                             signer: String) -> KeySetRuleError? {
        if let e = check(current: current, next: next, signer: signer) { return e }
        let signerKey = KeyAccess.of(signer, in: current, groups: currentGroups)
        if signerKey?.manageAccess != true {
            if (currentGroups ?? []) != (nextGroups ?? []) {
                return KeySetRuleError(code: KeySetRuleError.notAllowed, detail: "only an owner can change groups")
            }
            let cur = Dictionary(current.map { ($0.keyId, $0) }, uniquingKeysWith: { a, _ in a })
            for k in next where !sameAccess(cur[k.keyId]?.access, k.access) {
                return KeySetRuleError(code: KeySetRuleError.notAllowed, detail: "only an owner can change access (\(k.keyId.prefix(8)))")
            }
        }
        return checkAccess(keys: next, groups: nextGroups)
    }

    static func sameAccess(_ a: [AccessGrant]?, _ b: [AccessGrant]?) -> Bool {
        guard let a, let b else { return a == nil && b == nil }
        return a == b
    }

    /// The rules that need no previous set: known roles, the shape of grants
    /// and groups, unknown groups, and roleExceedsAccess.
    public static func checkAccess(keys: [AdminKey], groups: [AccessGroup]?) -> KeySetRuleError? {
        func err(_ code: String, _ detail: String) -> KeySetRuleError { KeySetRuleError(code: code, detail: detail) }
        for k in keys where !AdminRole.isKnown(k.role) { return err(KeySetRuleError.unknownRole, k.role ?? "") }
        var defined = Set<String>()
        for g in groups ?? [] {
            guard validID(g.id), !g.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, g.name.utf8.count <= 128,
                  !g.name.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
                return err(KeySetRuleError.badAccess, "group \"\(g.id)\"")
            }
            guard defined.insert(g.id).inserted else { return err(KeySetRuleError.duplicateGroup, g.id) }
            if !g.machines.allSatisfy(validID) { return err(KeySetRuleError.badAccess, "group \(g.id): machine id") }
        }
        for k in keys {
            let who = String(k.keyId.prefix(8))
            for gr in k.access ?? [] {
                if !gr.machines.ids.allSatisfy(validID) { return err(KeySetRuleError.badAccess, "\(who): machine id") }
                for g in gr.machines.groups where !defined.contains(g) { return err(KeySetRuleError.unknownGroup, "\(who): \(g)") }
                if gr.logins?.isEmpty == true || gr.folders?.isEmpty == true {
                    return err(KeySetRuleError.badAccess, "\(who): an empty logins or folders list (leave it out: not limited)")
                }
                for l in gr.logins ?? [] where !validLogin(l) { return err(KeySetRuleError.badAccess, "\(who): login \"\(l)\"") }
                if !(gr.folders ?? []).allSatisfy(validID) { return err(KeySetRuleError.badAccess, "\(who): folder id") }
            }
        }
        for k in keys {
            if let access = k.access, !roleContained(k.role, access) {
                return err(KeySetRuleError.roleExceedsAccess, "\(k.keyId.prefix(8)) has role \(AdminRole.effective(k.role))")
            }
        }
        return nil
    }

    /// Every permission of the role's preset is granted on all machines, with
    /// logins (ssh.*) and folders (vault.*) not limited.
    public static func roleContained(_ role: String?, _ access: [AccessGrant]) -> Bool {
        (AccessPermission.preset(role) ?? []).allSatisfy { pg in
            pg.allow.allSatisfy { perm in
                let p = AccessPermission.index[perm]
                return access.contains { g in
                    g.allow.contains(perm)
                        && !(p?.scoped(by: AccessPermission.byMachines) == true && !g.machines.isAll)
                        && !(p?.scoped(by: AccessPermission.byLogins) == true && g.logins != nil)
                        && !(p?.scoped(by: AccessPermission.byFolders) == true && g.folders != nil)
                }
            }
        }
    }

    static func validID(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.count <= 128 && !s.unicodeScalars.contains { $0.properties.isWhitespace || $0.properties.generalCategory == .control }
    }

    static func validLogin(_ s: String) -> Bool {
        let b = Array(s.utf8)
        func ok(_ c: UInt8, first: Bool) -> Bool {
            (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x5F || (!first && (c == 0x2E || c == 0x2D))
        }
        guard (1...64).contains(b.count), ok(b[0], first: true) else { return false }
        return b.dropFirst().allSatisfy { ok($0, first: false) }
    }

    /// What the hub refuses with 409 (SPEC §34.4): the next set drops another
    /// key's access, or the groups, without otherwise changing that key, as
    /// an app too old for access would. ("access", keyId), ("groups", nil),
    /// or nil. To reset a key to its role, write the preset as its access.
    public static func droppedAccess(current: [AdminKey], currentGroups: [AccessGroup]?, next: [AdminKey], nextGroups: [AccessGroup]?,
                                     signer: String) -> (what: String, keyId: String?)? {
        let cur = Dictionary(current.map { ($0.keyId, $0) }, uniquingKeysWith: { a, _ in a })
        for k in next where k.keyId != signer && k.access == nil {
            if let c = cur[k.keyId], c.access != nil, c.publicKey == k.publicKey, (c.deviceName ?? "") == (k.deviceName ?? ""),
               AdminRole.effective(c.role) == AdminRole.effective(k.role) {
                return ("access", k.keyId)
            }
        }
        if !(currentGroups ?? []).isEmpty, nextGroups == nil { return ("groups", nil) }
        return nil
    }
}

extension AdminKey {
    /// Reads the vault: `vault.read` in its access, else in its role's preset
    /// (SPEC §34.4). Vault permissions aren't scoped by machines, and folders
    /// aren't looked at yet (the vault is all or nothing until vault folders).
    public var readsVault: Bool { KeyAccess(role: role, access: access).allows(AccessPermission.vaultRead).isAllowed }
    /// Writes the vault: `vault.write`, as `readsVault`.
    public var writesVault: Bool { KeyAccess(role: role, access: access).allows(AccessPermission.vaultWrite).isAllowed }
}

extension AgentCapability {
    /// Agents that enforce per-feature access (SPEC §34.4). Without it an
    /// agent applies each key's role (its floor), and refuses a key set with
    /// the role none.
    public static let access = "access"

    /// An agent reporting these capabilities enforces access and knows the
    /// role none. One that never reported them (nil) doesn't: fail closed.
    public static func enforcesAccess(_ capabilities: [String]?) -> Bool { capabilities?.contains(access) == true }
}

extension KeySetRules {
    /// The keys (ids, in `next`'s order) that `next` gives the role none and
    /// `current` doesn't: added with it, or changed to it (as Go's
    /// `GivesNone`). The hub (409) and the apps refuse such a set while any
    /// enrolled machine's agent doesn't enforce access; keeping a key's none,
    /// or taking it away, gives nothing new.
    public static func givesNone(current: [AdminKey], next: [AdminKey]) -> [String] {
        let cur = Dictionary(current.map { ($0.keyId, AdminRole.effective($0.role)) }, uniquingKeysWith: { a, _ in a })
        return next.filter { AdminRole.effective($0.role) == AdminRole.none && cur[$0.keyId] != AdminRole.none }.map(\.keyId)
    }
}

extension KeySetPayload {
    /// The next version of this set, built from it (so every key keeps its
    /// access and the groups stay, as an empty list once there were some):
    /// `change` edits the keys and groups. Sign only sets built from a set
    /// you verified (SPEC §34.2).
    public func next(now: Date = .now, _ change: (inout [AdminKey], inout [AccessGroup]?) -> Void) -> KeySetPayload {
        var keys = self.keys, groups = self.groups
        change(&keys, &groups)
        if self.groups != nil, groups == nil { groups = [] }
        return KeySetPayload(hubId: hubId, version: version + 1, keys: keys, issuedAt: now, groups: groups)
    }
}
