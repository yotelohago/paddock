import Foundation
import XCTest
@testable import PaddockProtocol

/// SPEC §34.4: the Swift permissions, presets, command → permission table,
/// evaluation and key set access rules match the shared fixtures (Go checks
/// the same files).
final class AccessTests: XCTestCase {
    static let roles = RolesTests.roles

    struct Rights: Decodable {
        struct Command: Decodable { var kind: String; var args: [String: JSONValue]?; var `class`: String; var permission: String }
        struct KindPermission: Decodable { var kinds: [String: String]; var actions: [String: [String: String]]; var unknown: String }
        struct Secret: Decodable { var permission: String }
        var rights: [String: RoleRights]
        var permissions: [AccessPermissionInfo]
        var presets: [String: [AccessGrant]]
        var hubScopeOf: [String: String]
        var kindPermission: KindPermission
        var secretDelivery: Secret
        var absentAccessMeans: String
        var commands: [Command]
    }

    func testRightsFixture() throws {
        let f = try JSONDecoder().decode(Rights.self, from: Data(contentsOf: Self.roles.appendingPathComponent("rights.json")))
        XCTAssertEqual(f.permissions, AccessPermission.all)
        XCTAssertEqual(f.presets.count, AdminRole.all.count)
        for (role, want) in f.presets { XCTAssertEqual(AccessPermission.preset(role), want, role) }
        XCTAssertNil(AccessPermission.preset("superuser"))
        XCTAssertEqual(AccessPermission.preset(nil), AccessPermission.preset(AdminRole.owner))
        // None (SPEC §34.4): no grant at all, contained in any access (even an empty one).
        XCTAssertEqual(AccessPermission.preset(AdminRole.none), [])
        XCTAssertTrue(AdminRole.isKnown(AdminRole.none))
        for access in [[], AccessPermission.preset(AdminRole.viewer)!, [AccessGrant(allow: [AccessPermission.cmdPower], machines: .some(groups: [], ids: ["m1"]))]] {
            XCTAssertTrue(KeySetRules.roleContained(AdminRole.none, access), "\(access)")
        }
        XCTAssertEqual(f.hubScopeOf, AccessPermission.hubScopeOf)
        for (kind, want) in f.kindPermission.kinds { XCTAssertEqual(AccessPermission.of(kind: kind, args: nil), want, kind) }
        for (kind, acts) in f.kindPermission.actions {
            for (a, want) in acts { XCTAssertEqual(AccessPermission.of(kind: kind, args: ["action": .string(a)]), want, "\(kind) \(a)") }
            XCTAssertEqual(AccessPermission.of(kind: kind, args: ["action": .string("fromTheFuture")]), f.kindPermission.unknown)
        }
        XCTAssertEqual(AccessPermission.of(kind: "aKindFromTheFuture", args: nil), f.kindPermission.unknown)
        for k in CommandKind.allCases {
            XCTAssertTrue((f.kindPermission.kinds[k.rawValue] != nil) != (f.kindPermission.actions[k.rawValue] != nil), "\(k) in kindPermission")
        }
        XCTAssertEqual(f.secretDelivery.permission, AccessPermission.secretDelivery)
        XCTAssertEqual(f.absentAccessMeans, "preset")
        for c in f.commands {
            XCTAssertEqual(AccessPermission.of(kind: c.kind, args: c.args), c.permission, "\(c.kind) \(String(describing: c.args))")
            XCTAssertEqual(AccessPermission.named(c.permission)?.class, c.class, c.permission)
        }
        // The presets reproduce `rights`.
        for (role, want) in f.rights {
            let k = KeyAccess(role: role, access: AccessPermission.preset(role))
            XCTAssertEqual(k.manageAccess, want.manageAccess, role)
            XCTAssertEqual(k.allows(AccessPermission.vaultRead).isAllowed, want.vaultRead, role)
            XCTAssertEqual(k.allows(AccessPermission.vaultWrite).isAllowed, want.vaultWrite, role)
            XCTAssertEqual(k.hubScopes, want.hubScopes, role)
            XCTAssertEqual(k.allowsSecretDelivery(on: "m1").isAllowed, RoleRights.of(role).allowsSecretDelivery, role)
            for c in f.commands {
                XCTAssertEqual(k.allowsCommand(kind: c.kind, args: c.args, on: "m1").isAllowed, want.commands.contains(c.class), "\(role) \(c.kind)")
            }
        }
    }

    enum Machines: Decodable, Equatable {
        case all, ids([String])
        init(from decoder: Decoder) throws {
            let c = try decoder.singleValueContainer()
            if let s = try? c.decode(String.self), s == "all" { self = .all } else { self = .ids(try c.decode([String].self)) }
        }
        init(_ m: AccessMachineSet) { self = m.all ? .all : .ids(m.ids.sorted()) }
    }

    struct Eval: Decodable {
        struct Case: Decodable {
            var name: String; var signer: String; var machine: String?; var kind: String?; var args: [String: JSONValue]?
            var permission: String?; var secretDelivery: Bool?; var allowed: Bool; var reason: String?
        }
        struct Expect: Decodable {
            var keyId: String; var hubScopes: [String]; var manageAccess: Bool; var customised: Bool
            var scopeMachines: [String: Machines]?; var machines: [String: Machines]?; var resolved: [AccessGrant]?
        }
        var groups: [AccessGroup]; var keys: [AdminKey]; var cases: [Case]; var expect: [Expect]
    }

    func testEvalFixture() throws {
        let f = try JSONDecoder().decode(Eval.self, from: Data(contentsOf: Self.roles.appendingPathComponent("access-eval.json")))
        XCTAssertGreaterThan(f.cases.count, 30)
        XCTAssertNil(KeySetRules.check(current: f.keys, currentGroups: f.groups, next: f.keys, nextGroups: f.groups, signer: f.keys[0].keyId))
        for c in f.cases {
            let d: AccessDecision
            if let k = KeyAccess.of(c.signer, in: f.keys, groups: f.groups) {
                if c.secretDelivery == true {
                    d = k.allowsSecretDelivery(on: c.machine!)
                } else if let kind = c.kind {
                    XCTAssertEqual(AccessPermission.of(kind: kind, args: c.args), c.permission, c.name)
                    d = k.allowsCommand(kind: kind, args: c.args, on: c.machine!)
                } else {
                    d = k.allows(c.permission!, on: c.machine)
                }
            } else {
                d = .denied(AccessDecision.unknownKey)
            }
            XCTAssertEqual(d.isAllowed, c.allowed, c.name)
            XCTAssertEqual(d.reason, c.reason, c.name)
        }
        for e in f.expect {
            let k = try XCTUnwrap(KeyAccess.of(e.keyId, in: f.keys, groups: f.groups))
            XCTAssertEqual(k.hubScopes, e.hubScopes, e.keyId)
            XCTAssertEqual(k.manageAccess, e.manageAccess, e.keyId)
            XCTAssertEqual(k.isCustomised, e.customised, e.keyId)
            for (sc, want) in e.scopeMachines ?? [:] { XCTAssertEqual(Machines(k.scopeMachines(sc)), want, "\(e.keyId.prefix(4)) \(sc)") }
            for (p, want) in e.machines ?? [:] { XCTAssertEqual(Machines(k.machines(for: p)), want, "\(e.keyId.prefix(4)) \(p)") }
            if let r = e.resolved { XCTAssertEqual(k.resolved, r, e.keyId) }
        }
    }

    struct State: Decodable { var keys: [AdminKey]; var groups: [AccessGroup]? }
    struct KeySetCases: Decodable {
        struct Case: Decodable {
            var name: String; var current: State; var next: JSONValue; var signer: String; var error: String?
        }
        struct Drop: Decodable { var name: String; var current: State; var next: State; var signer: String; var drops: String?; var keyId: String? }
        struct GivesNone: Decodable { var name: String; var current: State; var next: State; var keys: [String] }
        var cases: [Case]; var drops: [Drop]; var givesNone: [GivesNone]
    }

    func testKeySetsFixture() throws {
        let f = try JSONDecoder().decode(KeySetCases.self, from: Data(contentsOf: Self.roles.appendingPathComponent("access-keysets.json")))
        XCTAssertGreaterThan(f.cases.count, 20)
        for c in f.cases {
            let code: String?
            if let next = try? JSONDecoder().decode(State.self, from: JSONEncoder().encode(c.next)) {
                code = KeySetRules.check(current: c.current.keys, currentGroups: c.current.groups, next: next.keys, nextGroups: next.groups,
                                         signer: c.signer)?.code
            } else {
                code = "malformed"
            }
            XCTAssertEqual(code, c.error, c.name)
        }
        for d in f.drops {
            let got = KeySetRules.droppedAccess(current: d.current.keys, currentGroups: d.current.groups, next: d.next.keys,
                                                nextGroups: d.next.groups, signer: d.signer)
            XCTAssertEqual(got?.what, d.drops, d.name)
            XCTAssertEqual(got?.keyId, d.keyId, d.name)
        }
        XCTAssertGreaterThanOrEqual(f.givesNone.count, 5)
        for g in f.givesNone {
            XCTAssertEqual(KeySetRules.givesNone(current: g.current.keys, next: g.next.keys), g.keys, g.name)
        }
    }

    /// An agent knows the role none only when it reports the capability
    /// access; one that never reported its capabilities doesn't.
    func testEnforcesAccess() {
        XCTAssertFalse(AgentCapability.enforcesAccess(nil))
        XCTAssertFalse(AgentCapability.enforcesAccess([]))
        XCTAssertFalse(AgentCapability.enforcesAccess(["updateAgent", AgentCapability.roles]))
        XCTAssertTrue(AgentCapability.enforcesAccess([AgentCapability.roles, AgentCapability.access]))
    }

    /// The new fields survive a decode and encode, and a set without them
    /// encodes as before.
    func testCoding() throws {
        let g = AccessGrant(allow: [AccessPermission.cmdPower], machines: .some(groups: ["lab"], ids: []), logins: ["alex"])
        let data = try PaddockJSON.makeEncoder().encode(g)
        XCTAssertEqual(String(data: data, encoding: .utf8), #"{"allow":["cmd.power"],"logins":["alex"],"machines":{"groups":["lab"]}}"#)
        XCTAssertEqual(try JSONDecoder().decode(AccessGrant.self, from: data), g)
        XCTAssertEqual(String(data: try JSONEncoder().encode(AccessMachines.all), encoding: .utf8), #""all""#)
        for bad in [#"{"Allow":["x"],"machines":"all"}"#, #"{"allow":["x"],"machines":"none"}"#, #"{"allow":["x"],"machines":5}"#,
                    #"{"allow":["x"]}"#, #"{"allow":null,"machines":"all"}"#] {
            XCTAssertThrowsError(try JSONDecoder().decode(AccessGrant.self, from: Data(bad.utf8)), bad)
        }
        let p = KeySetPayload(hubId: "hub_x", version: 1, keys: [AdminKey(keyId: "k", publicKey: "p")], issuedAt: Date(timeIntervalSince1970: 0))
        let json = String(data: try PaddockJSON.makeEncoder().encode(p), encoding: .utf8)!
        XCTAssertFalse(json.contains("groups") || json.contains("access"), json)
        // Built from a set that had groups, the next one keeps them (empty at least).
        var withGroups = p; withGroups.groups = [AccessGroup(id: "lab", name: "Lab", machines: [])]
        XCTAssertEqual(withGroups.next { _, groups in groups = nil }.groups, [])
        XCTAssertNil(p.next { _, _ in }.groups)
        XCTAssertEqual(withGroups.next { _, _ in }.version, 2)
    }
}
