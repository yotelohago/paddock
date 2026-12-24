import CryptoKit
import Foundation
import PaddockProtocol
@testable import PaddockVault
import XCTest

/// What a hub (or a device that still has the vault key, like a lost one)
/// can't do to the vault: get a new key wrapped to itself, get its own key
/// allowed, roll the vault back, or delete items (docs/vault.md).
final class AuthenticityTests: XCTestCase {
    let macA = TestDevice("Mac A")
    let macB = TestDevice("Mac B", role: AdminRole.admin)
    let lost = TestDevice("Lost iPhone")
    let attacker = TestDevice("Alex's iPad")

    /// Mac A (owner) created the vault and allowed Mac B and the iPhone, now lost.
    private func vault() async throws -> UnlockedVault { try await vaultAndRecoveryKey().0 }

    private func vaultAndRecoveryKey() async throws -> (UnlockedVault, RecoveryKey) {
        var v = UnlockedVault.create()
        try v.addOwnAccess(macA.request(v.document.vaultId))
        let all = [macA.adminKey, macB.adminKey, lost.adminKey]
        try v.grant(macB.request(v.document.vaultId), keySet: all, by: macA.keyId)
        try v.grant(lost.request(v.document.vaultId), keySet: all, by: macA.keyId)
        let rk = try v.newRecoveryKey()
        try v.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "router"), secret: "hunter2"), by: macA.keyId)
        try await v.signRecords(by: macA.keyId, signAll: macA.signAll)
        return (v, rk)
    }

    /// The key set Mac A verified after removing the lost iPhone from the hub.
    var keySet: [AdminKey] { [macA.adminKey, macB.adminKey] }

    private func assertOnlyAandB(_ doc: VaultDocument, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(Set(doc.wraps.filter { $0.kind == .secureEnclave }.compactMap(\.keyId)), [macA.keyId, macB.keyId], file: file, line: line)
        XCTAssertThrowsError(try attacker.open(doc), file: file, line: line)
        for w in doc.wraps where w.kind == .secureEnclave {
            // Whatever key id it claims, no wrap opens with the attacker's key.
            XCTAssertThrowsError(try UnlockedVault.unlock(doc, keyId: w.keyId!) { try self.attacker.agreement.sharedSecretFromKeyAgreement(with: $0) },
                                 file: file, line: line)
        }
    }

    // MARK: change key

    /// A wrap added by the hub, with the lost iPhone's help (it still has the
    /// vault key, so the wrap is genuine), never gets the new key.
    func testInjectedWrapReceivesNewKeyOnChangeKey() async throws {
        var mine = try await vault()
        var lostCopy = try lost.open(mine.document)
        try lostCopy.addDeviceWrap(recipient: attacker.agreement.publicKey, keyId: attacker.keyId, deviceName: "Alex's iPad")
        // Claiming the key id of a device in the key set, with a reading role, that was never allowed.
        let reader = TestDevice("Spare Mac", role: AdminRole.vaultReader)
        try lostCopy.addDeviceWrap(recipient: attacker.agreement.publicKey, keyId: reader.keyId, deviceName: "Spare Mac")
        let hub = lostCopy.document

        // With roles in the set, wraps the device list doesn't have aren't merged at all.
        var strict = mine
        let roles = VaultWriters(keySet: keySet + [reader.adminKey])
        let report = try strict.mergeReport(hub, writers: roles)
        XCTAssertEqual(Set(report.ignoredWraps), [attacker.keyId, reader.keyId])
        XCTAssertNil(strict.document.wraps.first { $0.keyId == attacker.keyId })

        // In a set of owners only (as before roles) they may merge, but stay unlisted.
        try mine.merge(hub, writers: VaultWriters(keySet: [macA.adminKey, lost.adminKey]))
        XCTAssertEqual(mine.accessList(keySet: keySet + [reader.adminKey]).first { $0.keyId == reader.keyId }?.status, .unlisted)

        mine.removeAccess(keyId: lost.keyId, by: macA.keyId)
        let change = try mine.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet + [reader.adminKey])
        XCTAssertFalse(change.kept.contains { $0.keyId == reader.keyId })
        assertOnlyAandB(mine.document)
        XCTAssertEqual(try macB.open(mine.document).revealSecret(id: "pw"), "hunter2")
    }

    /// Mac B's wrap swapped for one to the attacker's key (same key id and
    /// name): the key change wraps to Mac B's own key from its request.
    func testSwappedRecipientReceivesNewKey() async throws {
        let base = try await vault()
        var lostCopy = try lost.open(base.document)
        try lostCopy.addDeviceWrap(recipient: attacker.agreement.publicKey, keyId: macB.keyId, deviceName: "Mac B")
        let hub = lostCopy.document

        // Mac A merges the hub's copy: the swap isn't taken.
        var mine = base
        let report = try mine.mergeReport(hub, writers: VaultWriters(keySet: keySet + [lost.adminKey]))
        XCTAssertEqual(report.ignoredWraps, [macB.keyId])
        mine.removeAccess(keyId: lost.keyId, by: macA.keyId)
        try mine.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        assertOnlyAandB(mine.document)
        XCTAssertEqual(try macB.open(mine.document).revealSecret(id: "pw"), "hunter2")

        // A broken copy of Mac B's wrap (same key, garbage inside) isn't taken either.
        var broken = base.document
        let i = try XCTUnwrap(broken.wraps.firstIndex { $0.keyId == macB.keyId })
        broken.wraps[i].sealed = Sealed(box: Data(repeating: 1, count: 60).base64EncodedString())
        var kept = base
        XCTAssertEqual(try kept.mergeReport(broken, writers: nil).ignoredWraps, [macB.keyId])
        XCTAssertNoThrow(try macB.open(kept.document))

        // Mac A opens the swapped copy fresh: Mac B's wrap isn't to its key,
        // so Mac B is dropped (it asks again) and the attacker gets nothing.
        var fresh = try macA.open(hub)
        XCTAssertEqual(fresh.accessList(keySet: keySet).first { $0.keyId == macB.keyId }?.status, .wrongKey)
        let change = try fresh.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        XCTAssertEqual(change.dropped.first { $0.keyId == macB.keyId }?.status, .wrongKey)
        XCTAssertThrowsError(try attacker.open(fresh.document))
        XCTAssertThrowsError(try UnlockedVault.unlock(fresh.document, keyId: macB.keyId) { try self.attacker.agreement.sharedSecretFromKeyAgreement(with: $0) })

        // The lost iPhone rewriting Mac B's entry with the attacker's key
        // can't sign Mac B's request: the entry doesn't verify.
        var forged = try lost.open(base.document)
        var req = try macB.request(base.document.vaultId)
        req.agreementKey = attacker.agreement.publicKey.x963Representation.base64EncodedString()
        try forged.writeHolder(keyId: macB.keyId, payload: VaultHolder.Payload(req), by: lost.keyId, now: .now)
        try forged.addDeviceWrap(recipient: attacker.agreement.publicKey, keyId: macB.keyId, deviceName: "Mac B")
        var merged = base
        let r2 = try merged.mergeReport(forged.document, writers: nil)
        XCTAssertEqual(r2.refusedHolders, [macB.keyId])
        XCTAssertEqual(r2.ignoredWraps, [macB.keyId])
        var opened = try macA.open(forged.document)
        XCTAssertEqual(opened.accessList(keySet: keySet).first { $0.keyId == macB.keyId }?.status, .invalid)
        try opened.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        XCTAssertThrowsError(try UnlockedVault.unlock(opened.document, keyId: macB.keyId) { try self.attacker.agreement.sharedSecretFromKeyAgreement(with: $0) })
    }

    // MARK: allow

    /// The hub makes a request with a key of its own and lists that key as
    /// an approved device: Allow refuses it, because the key isn't in the set
    /// this device verified.
    func testHubFabricatedRequestIsGranted() async throws {
        var mine = try await vault()
        let hubKey = TestDevice("Alex's iPad")
        let fabricated = try hubKey.request(mine.document.vaultId)
        XCTAssertTrue(fabricated.verify(vaultId: mine.document.vaultId), "the request itself is well signed")
        XCTAssertThrowsError(try mine.grant(fabricated, keySet: keySet, by: macA.keyId)) {
            guard case .notAllowed = $0 as? VaultError else { return XCTFail("\($0)") }
        }
        XCTAssertNil(mine.document.wraps.first { $0.keyId == hubKey.keyId })
        // Mac B's key id and signing key with the hub's agreement key: the signature breaks.
        var swapped = try macB.request(mine.document.vaultId)
        swapped.agreementKey = hubKey.agreement.publicKey.x963Representation.base64EncodedString()
        XCTAssertThrowsError(try mine.grant(swapped, keySet: keySet, by: macA.keyId))
        // A device in the set whose role can't read the vault.
        let viewer = TestDevice("Front desk", role: AdminRole.viewer)
        XCTAssertThrowsError(try mine.grant(viewer.request(mine.document.vaultId), keySet: keySet + [viewer.adminKey], by: macA.keyId))
        // An operator (reads, doesn't write) can't allow anyone.
        let op = TestDevice("Ops laptop", role: AdminRole.operator)
        let newcomer = TestDevice("New Mac")
        XCTAssertThrowsError(try mine.grant(newcomer.request(mine.document.vaultId), keySet: keySet + [op.adminKey, newcomer.adminKey], by: op.keyId))
        // The codes differ when the key isn't the device's.
        XCTAssertNotEqual(swapped.accessCode(vaultId: mine.document.vaultId), try macB.request(mine.document.vaultId).accessCode(vaultId: mine.document.vaultId))
    }

    // MARK: rollback

    /// After a key change, the hub serves the old generation again: the old
    /// wrap still opens it, and anything saved there is readable to the lost
    /// device. A device that saw generation 1 refuses it.
    func testOldGenerationStillOpensAndAcceptsWrites() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let marks = VaultHighWaterFile(url: dir.appendingPathComponent("vault-high-water.json"))
        var v = try await vault()
        let gen0 = v.document
        try marks.check(gen0)
        try marks.record(gen0)
        v.removeAccess(keyId: lost.keyId, by: macA.keyId)
        try v.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        try await v.signRecords(by: macA.keyId, signAll: macA.signAll)
        try marks.check(v.document)
        try marks.record(v.document) // saved

        // The old copy opens, which is why the check has to come first.
        XCTAssertNoThrow(try macA.open(gen0))
        // The app restarted: the marks are on disk.
        let again = VaultHighWaterFile(url: marks.url)
        XCTAssertThrowsError(try again.check(gen0)) { guard case .rolledBack = $0 as? VaultError else { return XCTFail("\($0)") } }
        // An open vault refuses to merge it too (not "key changed": that would lock and reopen the old copy).
        XCTAssertThrowsError(try v.merge(gen0)) { guard case .rolledBack = $0 as? VaultError else { return XCTFail("\($0)") } }

        // In one generation: an older revision of an item, or of a device entry.
        var edited = v
        try edited.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "router"), secret: "new"), by: macA.keyId)
        try marks.record(edited.document)
        XCTAssertThrowsError(try marks.check(v.document))
        var removed = edited
        removed.removeAccess(keyId: macB.keyId, by: macA.keyId)
        try marks.record(removed.document)
        XCTAssertThrowsError(try marks.check(edited.document), "Mac B's entry from before its removal")
        XCTAssertNoThrow(try marks.check(removed.document))
        // Another vault in place of this one.
        XCTAssertThrowsError(try marks.check(UnlockedVault.create().document))
        try marks.forget()
        XCTAssertNoThrow(try marks.check(UnlockedVault.create().document))
    }

    // MARK: deletions

    /// A tombstone the hub makes up (higher revision, no sealed box, no
    /// signature) doesn't delete anything, with or without a key set.
    func testForgedTombstoneDeletesItem() async throws {
        let mine = try await vault()
        var hub = mine.document
        let i = try XCTUnwrap(hub.items.firstIndex { $0.id == "pw" })
        hub.items[i] = VaultRecord(id: "pw", revision: hub.items[i].revision + 1, updatedAt: .now, updatedBy: macA.keyId, deleted: true)
        let owners = VaultWriters(keySet: [macA.adminKey, lost.adminKey])
        XCTAssertTrue(owners.acceptsUnsigned)
        for writers in [nil, owners, VaultWriters(keySet: keySet)] {
            var v = mine
            XCTAssertEqual(try v.mergeReport(hub, writers: writers).refusedItems, ["pw"])
            XCTAssertEqual(try v.revealSecret(id: "pw"), "hunter2")
        }
        // The lost iPhone (it has the key) seals one: without a writer's
        // signature it is refused wherever there is a key set, even of owners.
        var lostCopy = try lost.open(mine.document)
        lostCopy.delete(id: "pw", by: lost.keyId)
        for writers in [owners, VaultWriters(keySet: keySet)] {
            var v = mine
            XCTAssertEqual(try v.mergeReport(lostCopy.document, writers: writers).refusedItems, ["pw"])
            XCTAssertNotNil(try v.item(id: "pw"))
        }
        try await lostCopy.signRecords(by: lost.keyId, signAll: lost.signAll)
        var v = mine
        XCTAssertEqual(try v.merge(lostCopy.document, writers: VaultWriters(keySet: keySet)), ["pw"], "signed, but not in the key set")
        // A writer's deletion, sealed and signed, is applied.
        var bCopy = try macB.open(mine.document)
        bCopy.delete(id: "pw", by: macB.keyId)
        try await bCopy.signRecords(by: macB.keyId, signAll: macB.signAll)
        XCTAssertEqual(try v.merge(bCopy.document, writers: VaultWriters(keySet: keySet)), [])
        XCTAssertNil(try v.item(id: "pw"))
    }

    /// A record that doesn't decrypt is left out of items() (reported), and
    /// never replaces a good one in a merge; duplicate ids don't crash.
    func testGarbageRecordDoesNotBreakTheVault() async throws {
        let mine = try await vault()
        var hub = mine.document
        let garbage = Sealed(box: Data(repeating: 7, count: 64).base64EncodedString())
        hub.items.append(VaultRecord(id: "junk", revision: 1, updatedAt: .now, updatedBy: macA.keyId, meta: garbage))
        let i = try XCTUnwrap(hub.items.firstIndex { $0.id == "pw" })
        var newer = hub.items[i]
        newer.revision += 1
        newer.meta = garbage
        hub.items.append(newer) // a duplicate id, newer and garbage
        // Opened fresh: the real "pw" wins over its garbage twin, "junk" is reported.
        let opened = try macA.open(hub)
        XCTAssertEqual(opened.document.items.map(\.id).sorted(), ["junk", "pw"])
        XCTAssertEqual(try opened.items().map(\.id), ["pw"])
        XCTAssertEqual(try opened.revealSecret(id: "pw"), "hunter2")
        XCTAssertEqual(opened.unreadableItems, ["junk"])
        // Merged: neither replaces anything.
        var v = mine
        XCTAssertEqual(Set(try v.mergeReport(hub, writers: nil).refusedItems), ["junk", "pw"])
        XCTAssertEqual(try v.revealSecret(id: "pw"), "hunter2")
        XCTAssertEqual(v.signatureStatus(writers: VaultWriters(keySet: keySet)).count, 1)
        // A key change leaves the garbage out instead of failing.
        var rekey = try macA.open(hub)
        let change = try rekey.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet + [lost.adminKey])
        XCTAssertEqual(change.unreadableItems, ["junk"])
        XCTAssertNil(rekey.document.items.first { $0.id == "junk" })
        XCTAssertEqual(try rekey.revealSecret(id: "pw"), "hunter2")
    }

    // MARK: the device list

    /// What a merge takes from another copy's device list, given the key set.
    func testDeviceListMergeRules() async throws {
        let (base, recoveryKey) = try await vaultAndRecoveryKey()
        let reader = TestDevice("Spare Mac", role: AdminRole.vaultReader)
        let op = TestDevice("Ops laptop", role: AdminRole.operator)
        let set = VaultWriters(keySet: keySet + [reader.adminKey, op.adminKey])

        // A reading device that got the key (recovery key) may list itself.
        var self1 = try UnlockedVault.unlock(base.document, recoveryKey: recoveryKey)
        try self1.addOwnAccess(reader.request(base.document.vaultId))
        var v = base
        XCTAssertEqual(try v.merge(self1.document, writers: set), [reader.keyId], "unsigned: refused")
        try await self1.signRecords(by: reader.keyId, signAll: reader.signAll)
        XCTAssertEqual(try v.merge(self1.document, writers: set), [])
        XCTAssertTrue(v.isListed(keyId: reader.keyId))

        // A non-writer can't list another device, even with its genuine request.
        var opCopy = try UnlockedVault.unlock(base.document, recoveryKey: recoveryKey)
        let newcomer = TestDevice("New Mac")
        try opCopy.writeHolder(keyId: newcomer.keyId, payload: VaultHolder.Payload(newcomer.request(base.document.vaultId)), by: op.keyId, now: .now)
        try opCopy.addDeviceWrap(recipient: newcomer.agreement.publicKey, keyId: newcomer.keyId, deviceName: "New Mac")
        try await opCopy.signRecords(by: op.keyId, signAll: op.signAll)
        var w = base
        let report = try w.mergeReport(opCopy.document, writers: VaultWriters(keySet: keySet + [op.adminKey, newcomer.adminKey]))
        XCTAssertEqual(report.refusedHolders, [newcomer.keyId])
        XCTAssertEqual(report.ignoredWraps, [newcomer.keyId])

        // A removal by a writer takes the wrap away on merge, and a replay of
        // the old wrap (or the old entry) doesn't bring it back.
        var bCopy = try macB.open(v.document)
        bCopy.removeAccess(keyId: reader.keyId, by: macB.keyId)
        try await bCopy.signRecords(by: macB.keyId, signAll: macB.signAll)
        let oldWrap = try XCTUnwrap(v.document.wraps.first { $0.keyId == reader.keyId })
        let oldEntry = try XCTUnwrap(v.document.holders?.first { $0.keyId == reader.keyId })
        XCTAssertEqual(try v.merge(bCopy.document, writers: set), [])
        XCTAssertNil(v.document.wraps.first { $0.keyId == reader.keyId })
        var replay = bCopy.document
        replay.wraps.append(oldWrap)
        replay.holders = (replay.holders ?? []).filter { $0.keyId != reader.keyId } + [oldEntry]
        XCTAssertEqual(try v.mergeReport(replay, writers: set).ignoredWraps, [reader.keyId])
        XCTAssertNil(v.document.wraps.first { $0.keyId == reader.keyId })
        // The removed device can't list itself again: only a writer can.
        var again = try UnlockedVault.unlock(v.document, recoveryKey: recoveryKey)
        XCTAssertThrowsError(try again.addOwnAccess(reader.request(base.document.vaultId)))
        try again.writeHolder(keyId: reader.keyId, payload: VaultHolder.Payload(reader.request(base.document.vaultId)), by: reader.keyId, now: .now)
        try await again.signRecords(by: reader.keyId, signAll: reader.signAll)
        XCTAssertEqual(try v.merge(again.document, writers: set), [reader.keyId])
    }

    /// A vault from before the device list: each device lists itself on its
    /// first save; until then a key change drops it (it asks again).
    func testVaultsFromBeforeTheDeviceList() async throws {
        var old = UnlockedVault.create()
        try old.addDeviceWrap(recipient: macA.agreement.publicKey, keyId: macA.keyId, deviceName: "Mac A")
        try old.addDeviceWrap(recipient: macB.agreement.publicKey, keyId: macB.keyId, deviceName: "Mac B")
        _ = try old.newRecoveryKey()
        try old.put(VaultItem(id: "pw", kind: .password, meta: .init(label: "router"), secret: "hunter2"), by: macA.keyId)
        XCTAssertNil(old.document.holders)
        let json = String(decoding: try JSONEncoder().encode(old.document), as: UTF8.self)
        XCTAssertFalse(json.contains("holders"), "written as before until a device lists itself")

        var a = try macA.open(old.document)
        XCTAssertFalse(a.isListed(keyId: macA.keyId))
        XCTAssertThrowsError(try a.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet), "list yourself first")
        try a.addOwnAccess(macA.request(a.document.vaultId))
        try await a.signRecords(by: macA.keyId, signAll: macA.signAll)
        XCTAssertTrue(a.isListed(keyId: macA.keyId))
        XCTAssertEqual(a.changeKeyPlan(keySet: keySet).dropped.map(\.status), [.unlisted])

        // Mac B opens and saves once; Mac A merges its entry.
        var b = try macB.open(a.document)
        try b.addOwnAccess(macB.request(b.document.vaultId))
        try await b.signRecords(by: macB.keyId, signAll: macB.signAll)
        XCTAssertEqual(try a.merge(b.document, writers: VaultWriters(keySet: keySet)), [])
        XCTAssertEqual(Set(a.changeKeyPlan(keySet: keySet).kept.map(\.keyId)), [macA.keyId, macB.keyId])
        try a.changeKey(newRecoveryKey: .generate(), by: macA.keyId, keySet: keySet)
        XCTAssertEqual(try macB.open(a.document).revealSecret(id: "pw"), "hunter2")
    }

    /// Entries and their signatures survive the hub's JSON.
    func testDeviceListRoundTripsAndVerifies() async throws {
        let v = try await vault()
        let e = JSONEncoder(); e.dateEncodingStrategy = .custom { d, enc in var c = enc.singleValueContainer(); try c.encode(PaddockDate.format(d)) }
        let d = JSONDecoder(); d.dateDecodingStrategy = .custom { dec in PaddockDate.parse(try dec.singleValueContainer().decode(String.self))! }
        let back = try d.decode(VaultDocument.self, from: try e.encode(v.document))
        XCTAssertEqual(back.holders?.count, 3)
        for h in back.holders ?? [] {
            XCTAssertTrue(h.hasValidSignature(vaultId: back.vaultId, generation: back.generation, publicKeyX963: macA.signingX963))
        }
        let o = try macA.open(back)
        XCTAssertEqual(o.accessList(keySet: keySet + [lost.adminKey]).map(\.status), [.verified, .verified, .verified])
        XCTAssertEqual(o.accessList(keySet: keySet).first { $0.keyId == lost.keyId }?.deviceName, "Lost iPhone")
    }

}
