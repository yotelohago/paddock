import CryptoKit
import Foundation
@testable import PaddockVault
import XCTest

final class VaultTests: XCTestCase {
    /// A Mac's key-agreement key, in software for tests (the app uses the Secure Enclave).
    let macA = P256.KeyAgreement.PrivateKey()
    let macB = P256.KeyAgreement.PrivateKey()

    func newVault() throws -> (UnlockedVault, RecoveryKey) {
        var v = UnlockedVault.create()
        try v.addDeviceWrap(recipient: macA.publicKey, keyId: "kA", deviceName: "Mac A")
        let rk = try v.newRecoveryKey()
        return (v, rk)
    }

    func testItemsRoundTripAndSecretsStaySeparate() throws {
        var (v, _) = try newVault()
        let key = VaultItem(kind: .sshKey, machineId: "m1",
                            meta: .init(label: "deploy", fields: ["type": "ed25519", "publicKey": "ssh-ed25519 AAAA… deploy"]),
                            secret: "(placeholder private key)")
        try v.put(key, by: "kA")
        // Nothing readable in the stored document.
        let json = String(decoding: try JSONEncoder().encode(v.document), as: UTF8.self)
        XCTAssertFalse(json.contains("deploy"))
        XCTAssertFalse(json.contains("OPENSSH"))
        let items = try v.items()
        XCTAssertEqual(items.count, 1)
        XCTAssertEqual(items[0].meta.label, "deploy")
        XCTAssertNil(items[0].secret, "secrets are revealed one by one")
        XCTAssertEqual(try v.revealSecret(id: key.id), key.secret)
        // Editing the meta keeps the secret.
        var edited = items[0]
        edited.meta.label = "deploy (prod)"
        try v.put(edited, by: "kA")
        XCTAssertEqual(try v.revealSecret(id: key.id), key.secret)
        XCTAssertEqual(v.document.items[0].revision, 2)
        v.delete(id: key.id, by: "kA")
        XCTAssertTrue(try v.items().isEmpty)
        XCTAssertEqual(v.document.items[0].revision, 3)
    }

    func testUnlockEveryWay() throws {
        var (v, rk) = try newVault()
        try v.put(VaultItem(kind: .password, meta: .init(label: "sudo"), secret: "hunter2"), by: "kA")
        try v.setPassphrase("correct horse battery staple", rounds: 100_000)
        let doc = v.document
        let id = doc.items[0].id

        let a = try UnlockedVault.unlock(doc, keyId: "kA") { try self.macA.sharedSecretFromKeyAgreement(with: $0) }
        XCTAssertEqual(try a.revealSecret(id: id), "hunter2")
        let r = try UnlockedVault.unlock(doc, recoveryKey: try RecoveryKey(text: rk.text.lowercased()))
        XCTAssertEqual(try r.revealSecret(id: id), "hunter2")
        let p = try UnlockedVault.unlock(doc, passphrase: "correct horse battery staple")
        XCTAssertEqual(try p.revealSecret(id: id), "hunter2")

        XCTAssertThrowsError(try UnlockedVault.unlock(doc, passphrase: "wrong")) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        XCTAssertThrowsError(try UnlockedVault.unlock(doc, recoveryKey: .generate())) { XCTAssertEqual($0 as? VaultError, .wrongKey) }
        XCTAssertThrowsError(try UnlockedVault.unlock(doc, keyId: "kB") { try self.macB.sharedSecretFromKeyAgreement(with: $0) }) {
            XCTAssertEqual($0 as? VaultError, .noUsableWrap)
        }
    }

    func testAnotherMacGetsTheVault() throws {
        var (v, _) = try newVault()
        try v.put(VaultItem(kind: .note, meta: .init(label: "n"), secret: "s"), by: "kA")
        // An unlocked Mac A wraps the vault key to Mac B's public key.
        try v.addDeviceWrap(recipient: macB.publicKey, keyId: "kB", deviceName: "Mac B")
        let b = try UnlockedVault.unlock(v.document, keyId: "kB") { try self.macB.sharedSecretFromKeyAgreement(with: $0) }
        XCTAssertEqual(try b.items().count, 1)
        v.removeDeviceWrap(keyId: "kB")
        XCTAssertThrowsError(try UnlockedVault.unlock(v.document, keyId: "kB") { try self.macB.sharedSecretFromKeyAgreement(with: $0) })
    }

    func testTamperingIsDetected() throws {
        var (v, _) = try newVault()
        let a = VaultItem(kind: .password, meta: .init(label: "a"), secret: "A")
        let b = VaultItem(kind: .password, meta: .init(label: "b"), secret: "B")
        try v.put(a, by: "kA")
        try v.put(b, by: "kA")
        // A hub swapping two items' secrets, or rolling one back, is caught.
        var doc = v.document
        let s0 = doc.items[0].secret
        doc.items[0].secret = doc.items[1].secret
        doc.items[1].secret = s0
        let t = try UnlockedVault.unlock(doc, keyId: "kA") { try self.macA.sharedSecretFromKeyAgreement(with: $0) }
        XCTAssertThrowsError(try t.revealSecret(id: a.id))
        var rolled = v.document
        rolled.items[0].revision = 7
        let u = try UnlockedVault.unlock(rolled, keyId: "kA") { try self.macA.sharedSecretFromKeyAgreement(with: $0) }
        XCTAssertThrowsError(try u.items())
        // Moving a wrap to another vault id doesn't open it either.
        var other = v.document
        other.vaultId = "someone-elses"
        XCTAssertThrowsError(try UnlockedVault.unlock(other, keyId: "kA") { try self.macA.sharedSecretFromKeyAgreement(with: $0) })
    }

    func testMergeKeepsTheNewestRevisionPerItem() throws {
        var (v, _) = try newVault()
        let item = VaultItem(kind: .note, meta: .init(label: "v1"), secret: "1")
        try v.put(item, by: "kA")
        var onMacB = try UnlockedVault.unlock(v.document, keyId: "kA") { try self.macA.sharedSecretFromKeyAgreement(with: $0) }
        var changed = item
        changed.meta.label = "v2"
        changed.secret = "2"
        try onMacB.put(changed, by: "kB")
        let extra = VaultItem(kind: .note, meta: .init(label: "only on A"))
        try v.put(extra, by: "kA")
        try v.merge(onMacB.document)
        XCTAssertEqual(try v.item(id: item.id)?.meta.label, "v2")
        XCTAssertEqual(try v.revealSecret(id: item.id), "2")
        XCTAssertNotNil(try v.item(id: extra.id))
        // A deletion wins over an older edit.
        try onMacB.merge(v.document)
        onMacB.delete(id: extra.id, by: "kB")
        var stale = v
        try stale.merge(onMacB.document)
        XCTAssertNil(try stale.item(id: extra.id))
    }

    func testRestoreBringsBackDeletedItems() throws {
        var (v, rk) = try newVault()
        let a = VaultItem(kind: .sshKey, meta: .init(label: "key A"), secret: "A")
        let b = VaultItem(kind: .sshKey, meta: .init(label: "key B"), secret: "B")
        try v.put(a, by: "kA")
        try v.put(b, by: "kA")
        let export = v.document                    // the file
        v.delete(id: a.id, by: "kA")               // deleted after exporting
        var bEdited = try v.item(id: b.id)!
        bEdited.meta.label = "key B (renamed)"
        try v.put(bEdited, by: "kA")               // changed after exporting
        // Syncing wouldn't bring A back (the deletion is newer)…
        var synced = v
        try synced.merge(export)
        XCTAssertNil(try synced.item(id: a.id))
        // …restoring does, and keeps the newer edit of B.
        let file = try UnlockedVault.unlock(export, recoveryKey: rk)
        let restored = try v.restore(from: file, by: "kA")
        XCTAssertEqual(restored, [a.id])
        XCTAssertEqual(try v.revealSecret(id: a.id), "A")
        XCTAssertEqual(try v.item(id: b.id)?.meta.label, "key B (renamed)")
        // Restoring again changes nothing.
        XCTAssertEqual(try v.restore(from: file, by: "kA"), [])
    }

    func testNewRecoveryKeyRetiresTheOldOne() throws {
        var (v, old) = try newVault()
        let new = RecoveryKey.generate()
        try v.setRecoveryKey(new)
        XCTAssertNoThrow(try UnlockedVault.unlock(v.document, recoveryKey: new))
        XCTAssertThrowsError(try UnlockedVault.unlock(v.document, recoveryKey: old))
        XCTAssertEqual(v.document.wraps.filter { $0.kind == .recovery }.count, 1)
    }

    func testUnknownKindsAreSkipped() throws {
        var (v, _) = try newVault()
        try v.put(VaultItem(kind: .system, meta: .init(label: "router", fields: ["os": "network"])), by: "kA")
        try v.put(VaultItem(kind: .note, meta: .init(label: "n")), by: "kA")
        XCTAssertEqual(try v.items().map(\.kind).sorted { $0.rawValue < $1.rawValue }, [.note, .system])
        XCTAssertEqual(try JSONDecoder().decode(VaultItem.Kind.self, from: Data("\"somethingNew\"".utf8)), .unknown)
    }

    func testRecoveryKeyText() throws {
        let rk = RecoveryKey.generate()
        XCTAssertEqual(rk.groups.count, 13)
        XCTAssertTrue(rk.groups.allSatisfy { $0.count == 4 })
        XCTAssertEqual(try RecoveryKey(text: rk.text), rk)
        // Forgiving input: lower case, spaces, look-alikes.
        let sloppy = rk.text.lowercased().replacingOccurrences(of: "-", with: " ").replacingOccurrences(of: "0", with: "o")
        XCTAssertEqual(try RecoveryKey(text: sloppy), rk)
        XCTAssertThrowsError(try RecoveryKey(text: String(rk.text.dropLast())))
        XCTAssertThrowsError(try RecoveryKey(text: rk.text.replacingOccurrences(of: "-", with: "") + "A"))
    }

    func testDocumentRoundTripsAsJSON() throws {
        var (v, _) = try newVault()
        try v.put(VaultItem(kind: .connection, meta: .init(label: "web", fields: ["host": "10.0.0.5", "user": "ops"])), by: "kA")
        let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601
        let back = try d.decode(VaultDocument.self, from: e.encode(v.document))
        let u = try UnlockedVault.unlock(back, keyId: "kA") { try self.macA.sharedSecretFromKeyAgreement(with: $0) }
        XCTAssertEqual(try u.items()[0].meta.fields["host"], "10.0.0.5")
    }
}

final class WrapRequestTests: XCTestCase {
    func testSignedRequestGrantsAccess() throws {
        let macA = P256.KeyAgreement.PrivateKey()
        var v = UnlockedVault.create()
        try v.addDeviceWrap(recipient: macA.publicKey, keyId: "kA", deviceName: "Mac A")
        _ = try v.newRecoveryKey()
        try v.put(VaultItem(kind: .password, meta: .init(label: "sudo"), secret: "pw"), by: "kA")

        // Mac B: its signing key (approved on the hub) and a new agreement key.
        let signB = P256.Signing.PrivateKey()
        let agreeB = P256.KeyAgreement.PrivateKey()
        let signPub = signB.publicKey.x963Representation
        let keyIdB = SHA256.hash(data: signPub).prefix(16).map { String(format: "%02x", $0) }.joined()
        let at = Date(timeIntervalSince1970: 1_800_000_000)
        let ka = agreeB.publicKey.x963Representation.base64EncodedString()
        let sig = try signB.signature(for: WrapRequest.message(vaultId: v.document.vaultId, keyId: keyIdB, agreementKey: ka, requestedAt: at))
        let req = WrapRequest(keyId: keyIdB, deviceName: "Mac B", agreementKey: ka, signingKey: signPub.base64EncodedString(),
                              signature: sig.derRepresentation.base64EncodedString(), requestedAt: at)
        var docOnHub = v.document
        docOnHub.addRequest(req)
        XCTAssertEqual(docOnHub.openRequests.count, 1)

        // Mac A merges the hub's copy and grants it.
        try v.merge(docOnHub)
        XCTAssertEqual(v.document.openRequests.count, 1)
        // A hub swapping in its own agreement key breaks the signature.
        var forged = req
        forged.agreementKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
        XCTAssertThrowsError(try v.grant(forged, approvedSigningKey: req.signingKey))
        // A request signed by a key that isn't the approved one is refused.
        XCTAssertThrowsError(try v.grant(req, approvedSigningKey: P256.Signing.PrivateKey().publicKey.x963Representation.base64EncodedString()))
        try v.grant(req, approvedSigningKey: req.signingKey)
        XCTAssertTrue(v.document.openRequests.isEmpty)
        let b = try UnlockedVault.unlock(v.document, keyId: keyIdB) { try agreeB.sharedSecretFromKeyAgreement(with: $0) }
        XCTAssertEqual(try b.revealSecret(id: b.items()[0].id), "pw")
    }

    func testWithdrawOwnRequest() {
        let at = Date(timeIntervalSince1970: 1_800_000_000)
        func req(_ id: String) -> WrapRequest {
            WrapRequest(keyId: id, deviceName: id, agreementKey: "A", signingKey: "S", signature: "G", requestedAt: at)
        }
        var doc = VaultDocument(vaultId: "v1", updatedAt: at)
        doc.addRequest(req("kB"))
        doc.addRequest(req("kC"))
        XCTAssertFalse(doc.withdrawRequest(keyId: "kX"))
        XCTAssertTrue(doc.withdrawRequest(keyId: "kB"))
        XCTAssertEqual(doc.requests?.map(\.keyId), ["kC"])
        XCTAssertTrue(doc.withdrawRequest(keyId: "kC"))
        XCTAssertNil(doc.requests)
        XCTAssertFalse(doc.withdrawRequest(keyId: "kC"))
    }
}
