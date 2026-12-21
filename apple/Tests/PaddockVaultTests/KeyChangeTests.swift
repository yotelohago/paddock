import CryptoKit
import Foundation
@testable import PaddockVault
import XCTest

/// Changing the vault key (keyGeneration): after removing a lost device.
final class KeyChangeTests: XCTestCase {
    let macA = P256.KeyAgreement.PrivateKey()
    let macB = P256.KeyAgreement.PrivateKey()
    let lost = P256.KeyAgreement.PrivateKey()

    private func vault() throws -> UnlockedVault {
        var v = UnlockedVault.create()
        try v.addDeviceWrap(recipient: macA.publicKey, keyId: "kA", deviceName: "Mac A")
        try v.addDeviceWrap(recipient: macB.publicKey, keyId: "kB", deviceName: "Mac B")
        try v.addDeviceWrap(recipient: lost.publicKey, keyId: "kLost", deviceName: "Lost iPhone")
        _ = try v.newRecoveryKey()
        try v.setPassphrase("correct horse battery staple", rounds: 100_000)
        try v.put(VaultItem(id: "pw", kind: .password, machineId: "m1", meta: .init(label: "sudo"), secret: "hunter2"), by: "kA")
        try v.put(VaultItem(id: "note", kind: .note, meta: .init(label: "Wi-Fi"), secret: "guest"), by: "kA")
        try v.put(VaultItem(id: "gone", kind: .password, meta: .init(label: "old"), secret: "x"), by: "kA")
        v.delete(id: "gone", by: "kA")
        return v
    }

    private func open(_ doc: VaultDocument, _ key: P256.KeyAgreement.PrivateKey, _ id: String) throws -> UnlockedVault {
        try UnlockedVault.unlock(doc, keyId: id) { try key.sharedSecretFromKeyAgreement(with: $0) }
    }

    func testRekeyRoundTrip() throws {
        var v = try vault()
        let before = v.document
        v.removeDeviceWrap(keyId: "kLost")
        let rk = RecoveryKey.generate()
        try v.changeKey(newRecoveryKey: rk, by: "kA")
        let doc = v.document
        XCTAssertEqual(doc.keyGeneration, 1)
        XCTAssertEqual(doc.vaultId, before.vaultId)
        XCTAssertEqual(doc.wraps.filter { $0.kind == .secureEnclave }.compactMap(\.keyId).sorted(), ["kA", "kB"])
        XCTAssertFalse(doc.wraps.contains { $0.kind == .passphrase }, "the passphrase wrap is dropped")
        // Every remaining way in opens it, with the same items and secrets.
        for (key, id) in [(macA, "kA"), (macB, "kB")] {
            let o = try open(doc, key, id)
            XCTAssertEqual(try o.items().map(\.id).sorted(), ["note", "pw"])
            XCTAssertEqual(try o.revealSecret(id: "pw"), "hunter2")
        }
        XCTAssertEqual(try UnlockedVault.unlock(doc, recoveryKey: rk).revealSecret(id: "note"), "guest")
        // Survives a JSON round trip (the hub stores it as is).
        let decoded = try JSONDecoder().decode(VaultDocument.self, from: try JSONEncoder().encode(doc))
        XCTAssertEqual(decoded.generation, 1)
        XCTAssertEqual(try open(decoded, macB, "kB").revealSecret(id: "pw"), "hunter2")
    }

    func testHistoryAndTombstonesSurvive() throws {
        var v = try vault()
        let revs = Dictionary(uniqueKeysWithValues: v.document.items.map { ($0.id, $0.revision) })
        try v.changeKey(newRecoveryKey: .generate(), by: "kA")
        for r in v.document.items { XCTAssertEqual(r.revision, revs[r.id]! + 1, "re-sealed at a higher revision") }
        XCTAssertEqual(v.document.items.first { $0.id == "gone" }?.deleted, true, "deleted items stay deleted")
        XCTAssertNil(try v.item(id: "gone"))
        let o = try open(v.document, macA, "kA")
        XCTAssertNil(try o.item(id: "gone"))
        // Changing again moves on to generation 2.
        try v.changeKey(newRecoveryKey: .generate(), by: "kA")
        XCTAssertEqual(v.document.generation, 2)
        XCTAssertEqual(try open(v.document, macB, "kB").revealSecret(id: "pw"), "hunter2")
    }

    func testRemovedDeviceCantOpenAfterRekey() throws {
        var v = try vault()
        let lostWrap = try XCTUnwrap(v.document.wraps.first { $0.keyId == "kLost" })
        let oldRecovery = try XCTUnwrap(v.document.wraps.first { $0.kind == .recovery })
        v.removeDeviceWrap(keyId: "kLost")
        try v.changeKey(newRecoveryKey: .generate(), by: "kA")
        XCTAssertThrowsError(try open(v.document, lost, "kLost")) { XCTAssertEqual($0 as? VaultError, .noUsableWrap) }
        // Even putting its old wrap back (a hub replaying it) doesn't open the new generation.
        var replay = v.document
        replay.wraps.append(lostWrap)
        XCTAssertThrowsError(try open(replay, lost, "kLost")) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        replay.wraps.removeAll { $0.kind == .recovery }
        replay.wraps.append(oldRecovery)
        XCTAssertThrowsError(try UnlockedVault.unlock(replay, recoveryKey: .generate()))
    }

    func testOldGenerationWriterIsRejected() throws {
        let original = try vault()
        var rekeyed = original
        try rekeyed.changeKey(newRecoveryKey: .generate(), by: "kA")
        // Mac B still has generation 0 open and edits an item.
        var stale = try open(original.document, macB, "kB")
        try stale.put(VaultItem(id: "pw", kind: .password, machineId: "m1", meta: .init(label: "sudo"), secret: "changed"), by: "kB")
        // Saving means merging the hub's copy first: refused, in both directions.
        XCTAssertThrowsError(try stale.merge(rekeyed.document)) { XCTAssertEqual($0 as? VaultError, .keyChanged) }
        var fresh = try open(rekeyed.document, macA, "kA")
        XCTAssertThrowsError(try fresh.merge(stale.document)) { XCTAssertEqual($0 as? VaultError, .keyChanged) }
        XCTAssertEqual(try fresh.revealSecret(id: "pw"), "hunter2")
        // A generation-0 wrap moved into the new document doesn't open it.
        var mixed = rekeyed.document
        mixed.wraps.removeAll { $0.keyId == "kB" }
        mixed.wraps.append(try XCTUnwrap(original.document.wraps.first { $0.keyId == "kB" }))
        XCTAssertThrowsError(try open(mixed, macB, "kB")) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
    }

    func testDocumentsWithoutTheFieldKeepWorking() throws {
        let v = try vault()
        let json = String(decoding: try JSONEncoder().encode(v.document), as: UTF8.self)
        XCTAssertFalse(json.contains("keyGeneration"), "generation 0 is written as before")
        let doc = try JSONDecoder().decode(VaultDocument.self, from: Data(json.utf8))
        XCTAssertEqual(doc.generation, 0)
        XCTAssertEqual(try open(doc, macA, "kA").revealSecret(id: "pw"), "hunter2")
    }
}
