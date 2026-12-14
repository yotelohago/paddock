import CryptoKit
import Foundation
import PaddockProtocol
import XCTest
@testable import PaddockVault

/// Cross-language vectors: protocol/fixtures/secrets/sealed.json holds agent
/// keys made by Go; the ciphertexts in it were sealed here, and Go's agent
/// tests open them.
final class MachineSecretTests: XCTestCase {
    static let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("protocol/fixtures/secrets/sealed.json")

    struct Vectors: Codable {
        var description: String
        var hubId, machineId, name, value: String
        var version: Int64
        var keys: [String: [String: String]]
        var ciphertexts: [String: String]
    }

    func load() throws -> Vectors { try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: Self.file)) }

    func testX25519SealOpensWithAgentKey() throws {
        let v = try load()
        let info = SecretPayload.info(hubId: v.hubId, machineId: v.machineId, name: v.name, version: v.version)
        let sealed = try MachineSecretSealer.seal(Data(v.value.utf8), kem: SecretKEM.x25519,
                                                  publicKey: Data(base64Encoded: v.keys["x25519"]!["publicKey"]!)!, info: info)
        let sk = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(base64Encoded: v.keys["x25519"]!["privateKey"]!)!)
        var r = try HPKE.Recipient(privateKey: sk, ciphersuite: .Curve25519_SHA256_ChachaPoly, info: info, encapsulatedKey: sealed.prefix(32))
        XCTAssertEqual(String(decoding: try r.open(sealed.dropFirst(32)), as: UTF8.self), v.value)
    }

    func testSealTargetDigestAndPreference() throws {
        let v = try load()
        let keys = v.keys.map { SecretKey(kem: $0.key, key: $0.value["publicKey"]!) }
        let (t, ct) = try MachineSecretSealer.seal(Data("x".utf8), to: keys, hubId: v.hubId, machineId: v.machineId, name: v.name, version: 2)
        XCTAssertEqual(t.digest, Data(SHA256.hash(data: Data(base64Encoded: ct)!)).base64EncodedString())
        if #available(macOS 26.0, *) { XCTAssertEqual(t.kem, SecretKEM.xwing) } else { XCTAssertEqual(t.kem, SecretKEM.x25519) }
        XCTAssertThrowsError(try MachineSecretSealer.seal(Data(), to: [], hubId: "h", machineId: "m", name: "n", version: 1))
        XCTAssertGreaterThan(MachineSecretSealer.nextVersion(after: Int64.max / 2), Int64.max / 2)
    }

    /// PADDOCK_WRITE_SECRET_VECTORS=1 refreshes the ciphertexts in the file.
    func testWriteVectors() throws {
        guard ProcessInfo.processInfo.environment["PADDOCK_WRITE_SECRET_VECTORS"] == "1" else { throw XCTSkip("vectors not rewritten") }
        var v = try load()
        let info = SecretPayload.info(hubId: v.hubId, machineId: v.machineId, name: v.name, version: v.version)
        for kem in [SecretKEM.x25519, SecretKEM.xwing] {
            v.ciphertexts[kem] = try MachineSecretSealer.seal(Data(v.value.utf8), kem: kem,
                                                              publicKey: Data(base64Encoded: v.keys[kem]!["publicKey"]!)!, info: info).base64EncodedString()
        }
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try (enc.encode(v) + Data("\n".utf8)).write(to: Self.file)
    }
}
