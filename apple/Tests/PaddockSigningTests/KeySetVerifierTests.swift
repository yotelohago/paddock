import Foundation
import PaddockProtocol
import PaddockSigning
import XCTest

/// The same key set chain the Go agents verify (fixtures/signing/keyset-roles.json).
final class KeySetVerifierTests: XCTestCase {
    struct Chain: Decodable { var v2: Signed; var v3Promote: Signed; var v3Leave: Signed }

    func testChain() throws {
        let v1 = try SigningTests().vector("keyset.json")
        let chain = try JSONDecoder().decode(Chain.self, from: Data(contentsOf: SigningTests.fixtures.appendingPathComponent("keyset-roles.json")))
        let hub = "hub_7f3c9a1e2b4d4e6f"
        let first = [AdminKey(keyId: v1.keyId, publicKey: v1.publicKey)]
        let p1 = try KeySetVerifier.verify(v1.signed, current: first, currentVersion: 0, hubId: hub)
        let p2 = try KeySetVerifier.verify(chain.v2, current: p1.keys, currentVersion: p1.version, hubId: hub)
        XCTAssertEqual(KeySetRules.role(of: "f910a1a5d3f655e65094e1d1281bf262", in: p2.keys), AdminRole.viewer)
        XCTAssertThrowsError(try KeySetVerifier.verify(chain.v3Promote, current: p2.keys, currentVersion: 2, hubId: hub)) { e in
            XCTAssertEqual((e as? KeySetVerifier.Failure).flatMap { if case .rule(let r) = $0 { r.code } else { nil } }, KeySetRuleError.notAllowed)
        }
        let p3 = try KeySetVerifier.verify(chain.v3Leave, current: p2.keys, currentVersion: 2, hubId: hub)
        XCTAssertEqual(p3.keys.count, 1)
        // Following the chain; replays, other hubs and strangers are refused.
        XCTAssertEqual(try KeySetVerifier.follow([v1.signed, chain.v2, chain.v3Leave], from: first, version: 0, hubId: hub)?.version, 3)
        XCTAssertThrowsError(try KeySetVerifier.verify(chain.v2, current: p2.keys, currentVersion: 2, hubId: hub))
        XCTAssertThrowsError(try KeySetVerifier.verify(chain.v2, current: p1.keys, currentVersion: 1, hubId: "hub_other"))
        XCTAssertThrowsError(try KeySetVerifier.verify(chain.v2, current: [], currentVersion: 1, hubId: hub))
    }

    struct AccessChain: Decodable { var v2: Signed; var v3Leave: Signed; var v3LeaveDropsGroups: Signed }

    /// SPEC §34.4: the chain with access and groups the Go agents verify
    /// (fixtures/signing/keyset-access.json).
    func testAccessChain() throws {
        let v1 = try SigningTests().vector("keyset.json")
        let chain = try JSONDecoder().decode(AccessChain.self,
                                             from: Data(contentsOf: SigningTests.fixtures.appendingPathComponent("keyset-access.json")))
        let hub = "hub_7f3c9a1e2b4d4e6f"
        let p1 = try KeySetVerifier.verify(v1.signed, current: [AdminKey(keyId: v1.keyId, publicKey: v1.publicKey)], currentVersion: 0, hubId: hub)
        let p2 = try KeySetVerifier.verify(chain.v2, current: p1.keys, groups: p1.groups, currentVersion: p1.version, hubId: hub)
        XCTAssertEqual(p2.groups?.map(\.id), ["lab"])
        let viewer = try XCTUnwrap(KeyAccess.of("f910a1a5d3f655e65094e1d1281bf262", in: p2.keys, groups: p2.groups))
        XCTAssertTrue(viewer.isCustomised)
        XCTAssertTrue(viewer.allowsCommand(kind: "reboot", args: nil, on: p2.groups![0].machines[0]).isAllowed)
        XCTAssertEqual(viewer.allowsCommand(kind: "reboot", args: nil, on: "01JM0000000000000000OTHER1").reason, AccessDecision.access)
        XCTAssertEqual(try KeySetVerifier.verify(chain.v3Leave, current: p2.keys, groups: p2.groups, currentVersion: 2, hubId: hub).keys.count, 1)
        XCTAssertThrowsError(try KeySetVerifier.verify(chain.v3LeaveDropsGroups, current: p2.keys, groups: p2.groups, currentVersion: 2, hubId: hub)) { e in
            XCTAssertEqual((e as? KeySetVerifier.Failure).flatMap { if case .rule(let r) = $0 { r.code } else { nil } }, KeySetRuleError.notAllowed)
        }
        XCTAssertEqual(try KeySetVerifier.follow([v1.signed, chain.v2, chain.v3Leave], from: [AdminKey(keyId: v1.keyId, publicKey: v1.publicKey)],
                                                 version: 0, hubId: hub)?.version, 3)
    }

    func testSignedRoundTrip() async throws {
        let owner = try SoftwareSigner(), viewer = try SoftwareSigner()
        let now = Date(timeIntervalSince1970: 1_796_680_800)
        let o = AdminKey(keyId: owner.keyId, publicKey: owner.publicKeyBase64)
        let v = AdminKey(keyId: viewer.keyId, publicKey: viewer.publicKeyBase64, role: AdminRole.viewer)
        let cur = [o, v]
        var promote = v; promote.role = AdminRole.owner
        let bad = try await CommandSigning.sign(KeySetPayload(hubId: "hub_x", version: 2, keys: [o, promote], issuedAt: now), with: viewer, reason: "t")
        XCTAssertThrowsError(try KeySetVerifier.verify(bad, current: cur, currentVersion: 1, hubId: "hub_x"))
        let good = try await CommandSigning.sign(KeySetPayload(hubId: "hub_x", version: 2, keys: [o, promote], issuedAt: now), with: owner, reason: "t")
        XCTAssertEqual(try KeySetVerifier.verify(good, current: cur, currentVersion: 1, hubId: "hub_x").version, 2)
    }
}
