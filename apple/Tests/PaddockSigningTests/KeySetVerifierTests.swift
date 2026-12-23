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
