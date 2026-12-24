import CryptoKit
import Foundation
import PaddockProtocol
@testable import PaddockVault
import XCTest

/// The shared vectors in protocol/fixtures/vault (the Kotlin core checks the same bytes).
final class VaultFixtureTests: XCTestCase {
    static let dir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("protocol/fixtures/vault")

    func load<T: Decodable>(_ name: String, as: T.Type) throws -> T {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            guard let date = PaddockDate.parse(s) else { throw VaultError.malformed("date \(s)") }
            return date
        }
        return try d.decode(T.self, from: Data(contentsOf: Self.dir.appendingPathComponent(name)))
    }

    func vault(_ vaultId: String, _ generation: Int, _ key: String, holders: [VaultHolder]? = nil, wraps: [KeyWrap] = []) throws -> UnlockedVault {
        var doc = VaultDocument(vaultId: vaultId, wraps: wraps, updatedAt: .now)
        doc.keyGeneration = generation
        doc.holders = holders
        return UnlockedVault(document: doc, key: SymmetricKey(data: try XCTUnwrap(Data(base64Encoded: key))))
    }

    struct Holders: Decodable {
        struct Writer: Decodable { var keyId: String; var publicKey: String }
        struct Entry: Decodable {
            var holder: VaultHolder; var aad: String; var nonce: String; var plaintext: String; var signedBytes: String; var requestMessage: String?
        }
        struct Wrap: Decodable { var keyId: String; var recipient: String; var listed: Bool }
        var vaultId: String; var keyGeneration: Int; var vaultKey: String; var writer: Writer; var entries: [Entry]; var wraps: [Wrap]
    }

    func testDeviceList() throws {
        let f = try load("holders.json", as: Holders.self)
        let v = try vault(f.vaultId, f.keyGeneration, f.vaultKey, holders: f.entries.map(\.holder))
        let writer = try XCTUnwrap(Data(base64Encoded: f.writer.publicKey))
        for e in f.entries {
            let h = e.holder
            let aad = VaultHolder.aad(vaultId: f.vaultId, keyId: h.keyId, revision: h.revision, generation: f.keyGeneration, removed: h.removed == true)
            XCTAssertEqual(String(decoding: aad, as: UTF8.self), e.aad)
            // Byte for byte: the plaintext sealed with the nonce is the box.
            let nonce = try AES.GCM.Nonce(data: XCTUnwrap(Data(base64Encoded: e.nonce)))
            XCTAssertEqual(try Wrapping.seal(Data(e.plaintext.utf8), with: v.key, aad: aad, nonce: nonce), h.sealed)
            XCTAssertEqual(String(decoding: h.signedBytes(vaultId: f.vaultId, generation: f.keyGeneration), as: UTF8.self), e.signedBytes)
            XCTAssertTrue(h.hasValidSignature(vaultId: f.vaultId, generation: f.keyGeneration, publicKeyX963: writer))
            switch v.holderState(of: h) {
            case .active(_, let p):
                XCTAssertEqual(String(decoding: try JSONEncoder.canonical.encode(p), as: UTF8.self), e.plaintext)
                let r = p.request
                XCTAssertEqual(String(decoding: WrapRequest.message(vaultId: f.vaultId, keyId: r.keyId, agreementKey: r.agreementKey, requestedAt: r.requestedAt), as: UTF8.self),
                               e.requestMessage)
                XCTAssertTrue(r.verify(vaultId: f.vaultId))
            case .removed:
                XCTAssertEqual(e.plaintext, "")
                XCTAssertNil(e.requestMessage)
            default:
                XCTFail("entry \(h.keyId) doesn't open")
            }
            // Another revision, generation or state doesn't open.
            var moved = h
            moved.revision += 1
            XCTAssertFalse(v.holderState(of: moved).isAuthentic)
            var flipped = h
            flipped.removed = h.removed == true ? nil : true
            XCTAssertFalse(v.holderState(of: flipped).isAuthentic)
            XCTAssertFalse(try vault(f.vaultId, f.keyGeneration + 1, f.vaultKey).holderState(of: h).isAuthentic)
        }
        for w in f.wraps {
            var listed = v
            listed.document.wraps = [KeyWrap(kind: .secureEnclave, keyId: w.keyId, deviceName: "", recipient: w.recipient, ephemeral: w.recipient, sealed: Sealed(box: ""))]
            XCTAssertEqual(listed.isListed(keyId: w.keyId), w.listed, w.keyId)
        }
    }

    struct Tombstones: Decodable {
        struct Refused: Decodable { var record: VaultRecord }
        var vaultId: String; var keyGeneration: Int; var vaultKey: String; var keyId: String; var publicKey: String
        var record: VaultRecord; var aad: String; var nonce: String; var signedBytes: String; var refused: [Refused]
    }

    func testTombstones() throws {
        let f = try load("tombstones.json", as: Tombstones.self)
        let v = try vault(f.vaultId, f.keyGeneration, f.vaultKey)
        let pk = try XCTUnwrap(Data(base64Encoded: f.publicKey))
        let r = f.record
        XCTAssertEqual(String(decoding: v.aad(r.id, UnlockedVault.tombstonePart, r.revision), as: UTF8.self), f.aad)
        let nonce = try AES.GCM.Nonce(data: XCTUnwrap(Data(base64Encoded: f.nonce)))
        XCTAssertEqual(try Wrapping.seal(Data(), with: v.key, aad: Data(f.aad.utf8), nonce: nonce), r.meta)
        XCTAssertEqual(String(decoding: r.signedBytes(vaultId: f.vaultId, generation: f.keyGeneration), as: UTF8.self), f.signedBytes)
        XCTAssertTrue(r.hasValidSignature(vaultId: f.vaultId, generation: f.keyGeneration, publicKeyX963: pk))
        XCTAssertTrue(v.opens(r))
        let writers = VaultWriters(keySet: [AdminKey(keyId: f.keyId, publicKey: f.publicKey)])
        XCTAssertTrue(writers.acceptsRecord(r, vaultId: f.vaultId, generation: f.keyGeneration))
        for x in f.refused {
            XCTAssertTrue(x.record.hasValidSignature(vaultId: f.vaultId, generation: f.keyGeneration, publicKeyX963: pk), "signed, and still refused")
            XCTAssertFalse(v.opens(x.record))
        }
    }

    struct AccessCodes: Decodable {
        struct Case: Decodable { var vaultId: String; var signingKey: String; var agreementKey: String; var code: String; var display: String }
        var type: String; var cases: [Case]
    }

    func testAccessCodes() throws {
        let f = try load("access-codes.json", as: AccessCodes.self)
        XCTAssertEqual(f.type, VaultAccessCode.type)
        for c in f.cases {
            let code = VaultAccessCode.of(vaultId: c.vaultId, signingKey: c.signingKey, agreementKey: c.agreementKey) ?? ""
            XCTAssertEqual(code, c.code)
            XCTAssertEqual(VaultAccessCode.display(code), c.display)
        }
    }

    struct Rollback: Decodable {
        struct Doc: Decodable {
            struct Item: Decodable { var id: String; var revision: Int }
            struct Holder: Decodable { var keyId: String; var revision: Int }
            var vaultId: String; var keyGeneration: Int?; var items: [Item]; var holders: [Holder]?
        }
        struct Case: Decodable { var name: String; var document: Doc; var accepted: Bool; var after: VaultHighWater? }
        var seen: VaultHighWater; var cases: [Case]
    }

    func testRollback() throws {
        let f = try load("rollback.json", as: Rollback.self)
        let box = Sealed(box: "")
        for c in f.cases {
            var doc = VaultDocument(vaultId: c.document.vaultId, updatedAt: .now)
            doc.keyGeneration = c.document.keyGeneration
            doc.items = c.document.items.map { VaultRecord(id: $0.id, revision: $0.revision, updatedAt: .now, updatedBy: "k") }
            doc.holders = c.document.holders?.map { VaultHolder(keyId: $0.keyId, revision: $0.revision, updatedAt: .now, updatedBy: "k", sealed: box) }
            XCTAssertEqual((try? f.seen.check(doc)) != nil, c.accepted, c.name)
            if let after = c.after {
                var marks = f.seen
                marks.record(doc)
                XCTAssertEqual(marks, after, c.name)
            }
        }
    }
}
