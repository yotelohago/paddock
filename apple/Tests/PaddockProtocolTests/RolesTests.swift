import Foundation
import XCTest
@testable import PaddockProtocol

/// SPEC §34.2: the Swift role table, command classes and key set rules match
/// the shared fixtures (Go checks the same files).
final class RolesTests: XCTestCase {
    static let roles = FixtureTests.fixtures.appendingPathComponent("roles")

    struct Rights: Decodable {
        struct Command: Decodable { var kind: String; var args: [String: JSONValue]?; var `class`: String }
        struct Secret: Decodable { var commandClass: String; var needsVaultRead: Bool }
        var roles: [String]
        var commandClasses: [String]
        var hubScopes: [String]
        var absentRoleMeans: String
        var rights: [String: RoleRights]
        var unknownRoleRights: RoleRights
        var secretDelivery: Secret
        var commands: [Command]
    }

    func testRightsFixture() throws {
        let f = try JSONDecoder().decode(Rights.self, from: Data(contentsOf: Self.roles.appendingPathComponent("rights.json")))
        XCTAssertEqual(f.roles, AdminRole.all)
        XCTAssertEqual(f.commandClasses, CommandClass.all)
        XCTAssertEqual(f.hubScopes, HubScope.all)
        XCTAssertEqual(AdminRole.effective(nil), f.absentRoleMeans)
        XCTAssertEqual(f.rights.count, AdminRole.all.count)
        for (role, want) in f.rights { XCTAssertEqual(RoleRights.of(role), want, role) }
        XCTAssertEqual(RoleRights.of("superuser"), f.unknownRoleRights)
        XCTAssertEqual(RoleRights.of(nil), RoleRights.of(AdminRole.owner))
        XCTAssertEqual(RoleRights.secretDeliveryClass, f.secretDelivery.commandClass)
        for c in f.commands {
            XCTAssertEqual(CommandClass.of(kind: c.kind, args: c.args), c.class, "\(c.kind) \(String(describing: c.args))")
        }
        // Every kind this version knows is in the fixture.
        let kinds = Set(f.commands.map(\.kind))
        for k in CommandKind.allCases { XCTAssertTrue(kinds.contains(k.rawValue), "\(k) isn't in rights.json") }
    }

    struct KeySetCases: Decodable {
        struct Case: Decodable { var name: String; var current: [AdminKey]; var next: [AdminKey]; var signer: String; var error: String? }
        var cases: [Case]
    }

    func testKeySetRulesFixture() throws {
        let f = try JSONDecoder().decode(KeySetCases.self, from: Data(contentsOf: Self.roles.appendingPathComponent("keysets.json")))
        XCTAssertGreaterThan(f.cases.count, 10)
        for c in f.cases {
            XCTAssertEqual(KeySetRules.check(current: c.current, next: c.next, signer: c.signer)?.code, c.error, c.name)
        }
    }

    func testBuildersKeepRolesAndAnOwner() throws {
        let now = Date(timeIntervalSince1970: 1_796_680_800)
        let a = AdminDevice(keyId: "a", publicKey: "A", deviceName: "Mac", status: "approved", createdAt: now, role: "owner")
        let b = AdminDevice(keyId: "b", publicKey: "B", deviceName: "iPhone", status: "approved", createdAt: now, role: "viewer")
        let c = AdminDevice(keyId: "c", publicKey: "C", deviceName: "iPad", status: "pending", createdAt: now)
        let d = AdminDevices(keySetVersion: 4, devices: [a, b, c])
        let approve = try XCTUnwrap(d.keySet(hubId: "hub_x", approving: "c", role: AdminRole.operator, now: now))
        XCTAssertEqual(approve.keys.map(\.role), [nil, "viewer", "operator"])
        XCTAssertNil(KeySetRules.check(current: d.approved.map(\.adminKey), next: approve.keys, signer: "a"))
        XCTAssertNil(d.keySet(hubId: "hub_x", removing: "a"), "never remove the last owner")
        XCTAssertEqual(d.keySet(hubId: "hub_x", removing: "b")?.keys.map(\.keyId), ["a"])
        XCTAssertNil(d.keySet(hubId: "hub_x", settingRole: "admin", of: "a"), "never demote the last owner")
        let promote = try XCTUnwrap(d.keySet(hubId: "hub_x", settingRole: "owner", of: "b", now: now))
        XCTAssertEqual(promote.keys.map(\.role), [nil, "owner"])
        XCTAssertNil(KeySetRules.check(current: d.approved.map(\.adminKey), next: promote.keys, signer: "a"))
        // Older hubs report no roles: everything is owner, as before.
        let old = AdminDevices(keySetVersion: 1, devices: [AdminDevice(keyId: "a", publicKey: "A", deviceName: "Mac", status: "approved", createdAt: now)])
        XCTAssertEqual(old.approved.map(\.adminKey.role), [nil])
    }
}

/// A kind this version doesn't know decodes (as .unknown) instead of failing
/// the whole list, and is classified as shell.
final class CommandKindTests: XCTestCase {
    func testUnknownKindDecodes() throws {
        let kinds = try JSONDecoder().decode([CommandKind].self, from: Data(#"["reboot","teleport"]"#.utf8))
        XCTAssertEqual(kinds, [.reboot, .unknown("teleport")])
        XCTAssertFalse(kinds[1].isKnown)
        XCTAssertEqual(String(data: try JSONEncoder().encode(kinds), encoding: .utf8), #"["reboot","teleport"]"#)
        XCTAssertNil(CommandKind(rawValue: "teleport"))
        XCTAssertEqual(CommandKind(rawValue: "powerSettings"), .powerSettings)
        XCTAssertEqual(CommandKind(wire: "teleport"), .unknown("teleport"))
        XCTAssertFalse(CommandKind.allCases.contains(.unknown("teleport")))
        XCTAssertEqual(CommandClass.of(kind: CommandKind.unknown("teleport").rawValue, args: nil), CommandClass.shell)
    }
}
