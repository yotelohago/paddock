import CryptoKit
import Foundation
import PaddockProtocol
@testable import PaddockVault
import XCTest

/// Changing the vault key (keyGeneration): after removing a lost device.
final class KeyChangeTests: XCTestCase {
    let macA = TestDevice("Mac A")
    let macB = TestDevice("Mac B")
    let lost = TestDevice("Lost iPhone")

    /// The key set Mac A verified once the lost iPhone was removed from the hub.
    var keySet: [AdminKey] { [macA.adminKey, macB.adminKey] }

    private func vault() throws -> UnlockedVault {
        var v = UnlockedVault.create()
        try v.addOwnAccess(macA.request(v.document.vaultId))
        let all = [macA.adminKey, macB.adminKey, lost.adminKey]
        try v.grant(macB.request(v.document.vaultId), keySet: all, by: macA.keyId)
        try v.grant(lost.request(v.document.vaultId), keySet: all, by: macA.keyId)
        _ = try v.newRecoveryKey()
        try v.setPassphrase("correct horse battery staple", rounds: 100_000)
        try v.put(VaultItem(id: "pw", kind: .password, machineId: "m1", meta: .init(label: "sudo"), secret: "hunter2"), by: macA.keyId)
        try v.put(VaultItem(id: "note", kind: .note, meta: .init(label: "Wi-Fi"), secret: "guest"), by: macA.keyId)
        try v.put(VaultItem(id: "gone", kind: .password, meta: .init(label: "old"), secret: "x"), by: macA.keyId)
        v.delete(id: "gone", by: macA.keyId)
        return v
    }

    func testRekeyRoundTrip() throws {
        var v = try vault()
        let before = v.document
        v.removeAccess(keyId: lost.keyId, by: macA.keyId)
        let rk = RecoveryKey.generate()
        let change = try v.changeKey(newRecoveryKey: rk, by: macA.keyId, keySet: keySet)
        XCTAssertEqual(Set(change.kept.map(\.keyId)), [macA.keyId, macB.keyId])
        XCTAssertTrue(change.dropped.isEmpty)
        let doc = v.document
        XCTAssertEqual(doc.keyGeneration, 1)
        XCTAssertEqual(doc.vaultId, before.vaultId)
        XCTAssertEqual(Set(doc.wraps.filter { $0.kind == .secureEnclave }.compactMap(\.keyId)), [macA.keyId, macB.keyId])
        XCTAssertEqual(Set((doc.holders ?? []).map(\.keyId)), [macA.keyId, macB.keyId], "the new generation lists who kept access")
        XCTAssertFalse(doc.wraps.contains { $0.kind == .passphrase }, "the passphrase wrap is dropped")
        // Every remaining way in opens it, with the same items and secrets.
        for d in [macA, macB] {
            let o = try d.open(doc)
            XCTAssertEqual(try o.items().map(\.id).sorted(), ["note", "pw"])
            XCTAssertEqual(try o.revealSecret(id: "pw"), "hunter2")
            XCTAssertTrue(o.isListed(keyId: d.keyId))
        }
        XCTAssertEqual(try UnlockedVault.unlock(doc, recoveryKey: rk).revealSecret(id: "note"), "guest")
        // Survives a JSON round trip (the hub stores it as is).
        let decoded = try JSONDecoder().decode(VaultDocument.self, from: try JSONEncoder().encode(doc))
        XCTAssertEqual(decoded.generation, 1)
        XCTAssertEqual(try macB.open(decoded).revealSecret(id: "pw"), "hunter2")
    }

    func testHistoryAndTombstonesSurvive() throws {
        var v = try vault()
        let revs = Dictionary(uniqueKeysWithValues: v.document.items.map { ($0.id, $0.revision) })
        try v.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        for r in v.document.items { XCTAssertEqual(r.revision, revs[r.id]! + 1, "re-sealed at a higher revision") }
        XCTAssertEqual(v.document.items.first { $0.id == "gone" }?.deleted, true, "deleted items stay deleted")
        XCTAssertTrue(v.opens(try XCTUnwrap(v.document.items.first { $0.id == "gone" })), "and the tombstone is sealed with the new key")
        XCTAssertNil(try v.item(id: "gone"))
        let o = try macA.open(v.document)
        XCTAssertNil(try o.item(id: "gone"))
        // Changing again moves on to generation 2.
        try v.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        XCTAssertEqual(v.document.generation, 2)
        XCTAssertEqual(try macB.open(v.document).revealSecret(id: "pw"), "hunter2")
    }

    func testRemovedDeviceCantOpenAfterRekey() throws {
        var v = try vault()
        let lostWrap = try XCTUnwrap(v.document.wraps.first { $0.keyId == lost.keyId })
        let oldRecovery = try XCTUnwrap(v.document.wraps.first { $0.kind == .recovery })
        v.removeAccess(keyId: lost.keyId, by: macA.keyId)
        try v.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        XCTAssertThrowsError(try lost.open(v.document)) { XCTAssertEqual($0 as? VaultError, .noUsableWrap) }
        // Even putting its old wrap back (a hub replaying it) doesn't open the new generation.
        var replay = v.document
        replay.wraps.append(lostWrap)
        XCTAssertThrowsError(try lost.open(replay)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        replay.wraps.removeAll { $0.kind == .recovery }
        replay.wraps.append(oldRecovery)
        XCTAssertThrowsError(try UnlockedVault.unlock(replay, recoveryKey: .generate()))
    }

    /// A device the key set no longer has doesn't get the new key, even when
    /// its wrap and entry are still in the vault (removed from the hub only).
    func testDeviceRemovedFromTheKeySetIsDropped() throws {
        var v = try vault()
        let plan = v.changeKeyPlan(keySet: keySet)
        XCTAssertEqual(plan.dropped.map(\.keyId), [lost.keyId])
        XCTAssertEqual(plan.dropped.first?.status, .notInKeySet)
        try v.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        XCTAssertNil(v.document.wraps.first { $0.keyId == lost.keyId })
        // A role without vault read doesn't keep it either.
        let demoted = [macA.adminKey, AdminKey(keyId: macB.keyId, publicKey: macB.adminKey.publicKey, role: AdminRole.viewer)]
        XCTAssertEqual(v.changeKeyPlan(keySet: demoted).dropped.map(\.status), [.roleCantRead])
        // Nor can a device that isn't a writer change the key.
        let reader = [AdminKey(keyId: macA.keyId, publicKey: macA.adminKey.publicKey, role: AdminRole.vaultReader), macB.adminKey]
        XCTAssertThrowsError(try v.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: reader)) {
            guard case .notAllowed = $0 as? VaultError else { return XCTFail("\($0)") }
        }
    }

    func testOldGenerationWriterIsRejected() throws {
        let original = try vault()
        var rekeyed = original
        try rekeyed.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        // Mac B still has generation 0 open and edits an item.
        var stale = try macB.open(original.document)
        try stale.put(VaultItem(id: "pw", kind: .password, machineId: "m1", meta: .init(label: "sudo"), secret: "changed"), by: macB.keyId)
        // Saving means merging the hub's copy first: refused, in both
        // directions (an older generation is a rollback, not a key change).
        XCTAssertThrowsError(try stale.merge(rekeyed.document)) { XCTAssertEqual($0 as? VaultError, .keyChanged) }
        var fresh = try macA.open(rekeyed.document)
        XCTAssertThrowsError(try fresh.merge(stale.document)) {
            guard case .rolledBack = $0 as? VaultError else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(try fresh.revealSecret(id: "pw"), "hunter2")
        // A generation-0 wrap moved into the new document doesn't open it.
        var mixed = rekeyed.document
        mixed.wraps.removeAll { $0.keyId == macB.keyId }
        mixed.wraps.append(try XCTUnwrap(original.document.wraps.first { $0.keyId == macB.keyId }))
        XCTAssertThrowsError(try macB.open(mixed)) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
    }

    func testDocumentsWithoutTheFieldKeepWorking() throws {
        let v = try vault()
        let json = String(decoding: try JSONEncoder().encode(v.document), as: UTF8.self)
        XCTAssertFalse(json.contains("keyGeneration"), "generation 0 is written as before")
        let doc = try JSONDecoder().decode(VaultDocument.self, from: Data(json.utf8))
        XCTAssertEqual(doc.generation, 0)
        XCTAssertEqual(try macA.open(doc).revealSecret(id: "pw"), "hunter2")
    }
}
