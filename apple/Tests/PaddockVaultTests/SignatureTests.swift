import CryptoKit
import Foundation
import PaddockProtocol
@testable import PaddockVault
import XCTest

/// SPEC §34.2: vault records are signed by their writer, and changes made
/// elsewhere are applied only when the writer's role may write the vault.
final class SignatureTests: XCTestCase {
    static let fixture = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("protocol/fixtures/vault/record-signatures.json")

    struct Fixture: Decodable {
        struct Entry: Decodable { var record: VaultRecord; var signedBytes: String }
        var vaultId: String; var keyGeneration: Int; var keyId: String; var publicKey: String; var records: [Entry]
    }

    /// The bytes and signatures Go checks too.
    func testFixture() throws {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            guard let date = PaddockDate.parse(s) else { throw VaultError.malformed("date") }
            return date
        }
        let f = try d.decode(Fixture.self, from: Data(contentsOf: Self.fixture))
        let pk = try XCTUnwrap(Data(base64Encoded: f.publicKey))
        for e in f.records {
            XCTAssertEqual(String(decoding: e.record.signedBytes(vaultId: f.vaultId, generation: f.keyGeneration), as: UTF8.self), e.signedBytes)
            XCTAssertTrue(e.record.hasValidSignature(vaultId: f.vaultId, generation: f.keyGeneration, publicKeyX963: pk))
            var changed = e.record
            changed.revision += 1
            XCTAssertFalse(changed.hasValidSignature(vaultId: f.vaultId, generation: f.keyGeneration, publicKeyX963: pk))
            XCTAssertFalse(e.record.hasValidSignature(vaultId: f.vaultId, generation: f.keyGeneration + 1, publicKeyX963: pk))
        }
    }

    struct Device {
        let signing = P256.Signing.PrivateKey()
        let role: String?
        var x963: Data { signing.publicKey.x963Representation }
        var keyId: String { SHA256.hash(data: x963).prefix(16).map { String(format: "%02x", $0) }.joined() }
        var adminKey: AdminKey { AdminKey(keyId: keyId, publicKey: x963.base64EncodedString(), role: role) }
        func signAll(_ d: [Data]) async throws -> [Data] { try d.map { try signing.signature(for: $0).derRepresentation } }
    }

    func testOnlyWritersChangesMerge() async throws {
        let admin = Device(role: AdminRole.admin), op = Device(role: AdminRole.operator), owner = Device(role: nil)
        let writers = VaultWriters(keySet: [owner.adminKey, admin.adminKey, op.adminKey])
        XCTAssertFalse(writers.acceptsUnsigned)
        let agree = P256.KeyAgreement.PrivateKey()
        var base = UnlockedVault.create()
        try base.addDeviceWrap(recipient: agree.publicKey, keyId: owner.keyId, deviceName: "Mac")
        _ = try base.newRecoveryKey()
        try base.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "router"), secret: "s1"), by: owner.keyId)
        try await base.signRecords(by: owner.keyId, signAll: owner.signAll)
        XCTAssertTrue(base.unsignedRecords(by: owner.keyId).isEmpty)
        XCTAssertEqual(base.signatureStatus(writers: writers)["pw"], .valid)

        // The operator holds the vault key, so it can seal a valid change, and sign it, but isn't a writer.
        var opCopy = base
        try opCopy.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "router (op)"), secret: "evil"), by: op.keyId)
        try await opCopy.signRecords(by: op.keyId, signAll: op.signAll)
        // An admin's change is a writer's.
        var adminCopy = base
        try adminCopy.put(VaultItem(id: "note", kind: .note, meta: .init(label: "hello")), by: admin.keyId)
        try await adminCopy.signRecords(by: admin.keyId, signAll: admin.signAll)
        // An unsigned change (an app too old to sign, or a forged writer id).
        var unsignedCopy = base
        try unsignedCopy.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "unsigned")), by: admin.keyId)

        var mine = base
        XCTAssertEqual(try mine.merge(opCopy.document, writers: writers), ["pw"])
        XCTAssertEqual(try mine.item(id: "pw")?.meta.label, "router")
        XCTAssertEqual(try mine.merge(unsignedCopy.document, writers: writers), ["pw"])
        XCTAssertEqual(try mine.merge(adminCopy.document, writers: writers), [])
        XCTAssertEqual(try mine.item(id: "note")?.meta.label, "hello")
        XCTAssertEqual(mine.signatureStatus(writers: writers)["note"], .valid)

        // A signature copied onto other content doesn't verify.
        var forged = opCopy.document
        forged.items[forged.items.firstIndex { $0.id == "pw" }!].updatedBy = admin.keyId
        XCTAssertEqual(try mine.merge(forged, writers: writers), ["pw"])
    }

    /// SPEC §34.4: a key's access decides, not only its role: an Operator
    /// given vault.write writes; a Viewer given vault.read reads; a key
    /// without access keeps its role's rights.
    func testWritersAndReadersFollowAccess() async throws {
        let owner = Device(role: nil)
        var writerOp = Device(role: AdminRole.operator).adminKey
        writerOp.access = AccessPermission.preset(AdminRole.operator)! + [AccessGrant(allow: [AccessPermission.vaultWrite], machines: .all)]
        var readerViewer = Device(role: AdminRole.viewer).adminKey
        readerViewer.access = AccessPermission.preset(AdminRole.viewer)! + [AccessGrant(allow: [AccessPermission.vaultRead], machines: .all)]
        let plainOp = Device(role: AdminRole.operator).adminKey, plainViewer = Device(role: AdminRole.viewer).adminKey
        XCTAssertTrue(writerOp.writesVault)
        XCTAssertTrue(readerViewer.readsVault)
        XCTAssertFalse(readerViewer.writesVault)
        XCTAssertTrue(plainOp.readsVault)
        XCTAssertFalse(plainOp.writesVault)
        XCTAssertFalse(plainViewer.readsVault)
        let writers = VaultWriters(keySet: [owner.adminKey, writerOp, readerViewer, plainOp, plainViewer])
        XCTAssertNotNil(writers.writers[writerOp.keyId])
        XCTAssertNil(writers.writers[plainOp.keyId])
        XCTAssertTrue(writers.readers.contains(readerViewer.keyId))
        XCTAssertFalse(writers.readers.contains(plainViewer.keyId))
    }

    /// Before roles (every key an owner), unsigned records still merge, so
    /// vaults written by older apps keep working.
    func testLegacyKeySetAcceptsUnsigned() throws {
        let a = Device(role: nil), b = Device(role: nil)
        let writers = VaultWriters(keySet: [a.adminKey, b.adminKey])
        XCTAssertTrue(writers.acceptsUnsigned)
        var base = UnlockedVault.create()
        try base.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "old")), by: a.keyId)
        var other = base
        try other.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "new")), by: b.keyId)
        XCTAssertEqual(try base.merge(other.document, writers: writers), [])
        XCTAssertEqual(try base.item(id: "pw")?.meta.label, "new")
        XCTAssertEqual(base.signatureStatus(writers: writers)["pw"], .unsigned)
    }

    /// Every change resets the signature; dates are whole milliseconds, so
    /// a signature survives encoding.
    func testSignatureSurvivesEncodingAndChangesResetIt() async throws {
        let a = Device(role: nil)
        var v = UnlockedVault.create()
        try v.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "x")), by: a.keyId, now: Date(timeIntervalSince1970: 1_796_680_800.123_456))
        try await v.signRecords(by: a.keyId, signAll: a.signAll)
        let e = JSONEncoder(); e.dateEncodingStrategy = .custom { d, enc in var c = enc.singleValueContainer(); try c.encode(PaddockDate.format(d)) }
        let d = JSONDecoder(); d.dateDecodingStrategy = .custom { dec in PaddockDate.parse(try dec.singleValueContainer().decode(String.self))! }
        let back = try d.decode(VaultDocument.self, from: try e.encode(v.document))
        XCTAssertTrue(back.items[0].hasValidSignature(vaultId: back.vaultId, generation: back.generation, publicKeyX963: a.x963))
        try v.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "y")), by: a.keyId)
        XCTAssertEqual(v.unsignedRecords(by: a.keyId), ["pw"])
        v.delete(id: "pw", by: a.keyId)
        XCTAssertNil(v.document.items[0].sig)
    }
}
