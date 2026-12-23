import CryptoKit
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

    /// The pairing proof: the same message as Go, and the fixture's proof verifies.
    func testPairProof() async throws {
        struct F: Decodable { var publicKey: String; var code: String; var message: String; var proof: String }
        let f = try JSONDecoder().decode(F.self, from: Data(contentsOf: Self.fixtures.appendingPathComponent("pair-proof.json")))
        XCTAssertEqual(PairRequest.proofMessage(code: f.code), Data(f.message.utf8))
        let key = try P256.Signing.PublicKey(x963Representation: Data(base64Encoded: f.publicKey)!)
        let sig = try P256.Signing.ECDSASignature(derRepresentation: Data(base64Encoded: f.proof)!)
        XCTAssertTrue(key.isValidSignature(sig, for: PairRequest.proofMessage(code: f.code)))
        XCTAssertFalse(key.isValidSignature(sig, for: PairRequest.proofMessage(code: f.code + "X")))
        let signer = try SoftwareSigner()
        let mine = try await CommandSigning.pairProof(code: f.code, with: signer, reason: "test")
        let s2 = try P256.Signing.ECDSASignature(derRepresentation: Data(base64Encoded: mine)!)
        XCTAssertTrue(try P256.Signing.PublicKey(x963Representation: signer.publicKeyX963).isValidSignature(s2, for: PairRequest.proofMessage(code: f.code)))
    }

    /// The same vectors the Go agent verifies: Swift and Go agree on key ids and signatures.
    func testVectorsVerify() throws {
        for name in ["batch.json", "cancel.json", "keyset.json", "backup.json"] {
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

    /// The backup request vector: the same passphrase digest and payload as Go.
    func testBackupVector() async throws {
        struct BackupVector: Decodable { var publicKey: String; var hubId: String; var passphrase: String; var passphraseSHA256: String; var signed: Signed }
        let v = try JSONDecoder().decode(BackupVector.self, from: Data(contentsOf: Self.fixtures.appendingPathComponent("backup.json")))
        XCTAssertEqual(BackupSigning.passphraseDigest(hubId: v.hubId, passphrase: v.passphrase), v.passphraseSHA256)
        let p = try PaddockJSON.makeDecoder().decode(BackupPayload.self, from: Data(base64Encoded: v.signed.payload)!)
        XCTAssertEqual(p.t, "paddock.backup.v1")
        XCTAssertEqual(p.passphraseSHA256, v.passphraseSHA256)
        XCTAssertEqual(p.hubId, v.hubId)

        let signer = try SoftwareSigner()
        let now = Date(timeIntervalSince1970: 1_796_680_800)
        let req = try await BackupSigning.request(hubId: "hub_x", passphrase: "long enough pass", with: signer, reason: "test", now: now)
        XCTAssertTrue(CommandSigning.verify(req.request, publicKey: signer.publicKeyBase64))
        let decoded = try PaddockJSON.makeDecoder().decode(BackupPayload.self, from: Data(base64Encoded: req.request.payload)!)
        XCTAssertEqual(decoded.passphraseSHA256, BackupSigning.passphraseDigest(hubId: "hub_x", passphrase: "long enough pass"))
        XCTAssertEqual(decoded.expiresAt.timeIntervalSince(decoded.issuedAt), 300)
    }

    func testKeySetVectorAndBuilders() throws {
        let v = try vector("keyset.json")
        let p = try PaddockJSON.makeDecoder().decode(KeySetPayload.self, from: Data(base64Encoded: v.signed.payload)!)
        XCTAssertEqual(p.t, "paddock.keyset.v1")
        XCTAssertEqual(p.version, 1)
        XCTAssertEqual(p.keys.map(\.deviceName), ["Alex's MacBook Air", "Alex's Mac mini"])

        let now = Date(timeIntervalSince1970: 1_796_680_800)
        let a = AdminDevice(keyId: "a", publicKey: "A", deviceName: "Air", status: "approved", createdAt: now)
        let b = AdminDevice(keyId: "b", publicKey: "B", deviceName: "Mini", status: "pending", createdAt: now)
        let devices = AdminDevices(keySetVersion: 3, devices: [a, b])
        let approve = try XCTUnwrap(devices.keySet(hubId: "hub_x", approving: "b", now: now))
        XCTAssertEqual(approve.version, 4)
        XCTAssertEqual(approve.keys.map(\.keyId), ["a", "b"])
        XCTAssertNil(devices.keySet(hubId: "hub_x", approving: "a"), "already approved")
        XCTAssertNil(devices.keySet(hubId: "hub_x", removing: "a"), "never remove the last approved Mac")
        let two = AdminDevices(keySetVersion: 4, devices: [a, AdminDevice(keyId: "b", publicKey: "B", deviceName: "Mini", status: "approved", createdAt: now)])
        XCTAssertEqual(two.keySet(hubId: "hub_x", removing: "a", now: now)?.keys.map(\.keyId), ["b"])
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
