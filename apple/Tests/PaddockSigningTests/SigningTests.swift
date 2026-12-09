import Foundation
import PaddockProtocol
import PaddockSigning
import XCTest

final class SigningTests: XCTestCase {
    static let fixtures = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("protocol/fixtures/signing")

    struct Vector: Decodable { var publicKey: String; var keyId: String; var signed: Signed }

    func vector(_ name: String) throws -> Vector {
        try JSONDecoder().decode(Vector.self, from: Data(contentsOf: Self.fixtures.appendingPathComponent(name)))
    }

    /// The same vectors the Go agent verifies: Swift and Go agree on key ids and signatures.
    func testVectorsVerify() throws {
        for name in ["batch.json", "cancel.json"] {
            let v = try vector(name)
            XCTAssertEqual(KeyID.of(Data(base64Encoded: v.publicKey)!), v.keyId, name)
            XCTAssertTrue(CommandSigning.verify(v.signed, publicKey: v.publicKey), name)
            var tampered = v.signed
            tampered.payload = Data("{}".utf8).base64EncodedString()
            XCTAssertFalse(CommandSigning.verify(tampered, publicKey: v.publicKey), name)
        }
        let batch = try PaddockJSON.makeDecoder().decode(BatchPayload.self, from: Data(base64Encoded: try vector("batch.json").signed.payload)!)
        XCTAssertEqual(batch.kind, .shell)
        XCTAssertEqual(batch.targets.count, 2)
    }

    func testSignRoundTrip() async throws {
        let signer = try SoftwareSigner()
        let now = Date(timeIntervalSince1970: 1_796_680_800)
        let batch = BatchPayload(batchId: ULID.make(now), hubId: "hub_x", targets: [Target(machineId: "m", commandId: ULID.make(now))],
                                 kind: .shell, args: ["script": .string("sw_vers")], runAs: "root", timeoutSec: 60,
                                 issuedAt: now, expiresAt: now.addingTimeInterval(600))
        let signed = try await CommandSigning.sign(batch, with: signer, reason: "test")
        XCTAssertEqual(signed.keyId, signer.keyId)
        XCTAssertTrue(CommandSigning.verify(signed, publicKey: signer.publicKeyBase64))
        let decoded = try PaddockJSON.makeDecoder().decode(BatchPayload.self, from: Data(base64Encoded: signed.payload)!)
        XCTAssertEqual(decoded, batch)
        XCTAssertEqual(decoded.t, "paddock.batch.v1")
    }

    func testSignAllOneBatchPerHub() async throws {
        let signer = try SoftwareSigner()
        let now = Date(timeIntervalSince1970: 1_796_680_800)
        let batches = ["hub_a", "hub_b"].map { hub in
            BatchPayload(batchId: ULID.make(now), hubId: hub, targets: [Target(machineId: "m-\(hub)", commandId: ULID.make(now))],
                         kind: .refreshInventory, args: [:], runAs: "root", timeoutSec: 60, issuedAt: now, expiresAt: now.addingTimeInterval(600))
        }
        let signed = try await CommandSigning.signAll(batches, with: signer, reason: "test")
        XCTAssertEqual(signed.count, 2)
        for (s, b) in zip(signed, batches) {
            XCTAssertTrue(CommandSigning.verify(s, publicKey: signer.publicKeyBase64))
            XCTAssertEqual(try PaddockJSON.makeDecoder().decode(BatchPayload.self, from: Data(base64Encoded: s.payload)!).hubId, b.hubId)
        }
    }

    /// Go decodes integer args (delaySec, patch values) into ints: they must not be encoded as 60.0.
    func testIntegerArgsEncodeAsIntegers() throws {
        let args: [String: JSONValue] = ["delaySec": .number(60), "patch": .object(["heartbeatIntervalSec": .number(20)])]
        let json = String(decoding: try PaddockJSON.makeEncoder().encode(args), as: UTF8.self)
        XCTAssertTrue(json.contains("\"delaySec\":60"), json)
        XCTAssertTrue(json.contains("\"heartbeatIntervalSec\":20"), json)
    }

    func testKeyIdFormatting() {
        XCTAssertEqual(KeyID.grouped("417f2c30990867ca1839e5b6ae927999"), "417f 2c30 9908 67ca 1839 e5b6 ae92 7999")
    }

    func testULID() {
        let a = ULID.make(Date(timeIntervalSince1970: 1_796_680_800))
        let b = ULID.make(Date(timeIntervalSince1970: 1_796_680_801))
        XCTAssertEqual(a.count, 26)
        XCTAssertNil(a.range(of: "[ILOU]", options: .regularExpression))
        XCTAssertLessThan(String(a.prefix(10)), String(b.prefix(10)))
    }
}
