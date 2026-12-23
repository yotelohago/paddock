import CryptoKit
import Foundation
import PaddockProtocol

// Vault write signatures (SPEC §34.2). Every record a device writes is signed
// with its admin key, and devices check the writer's role in the key set they
// verified before applying a change made elsewhere, so a device whose role
// can only read can't change the vault even through the hub (it holds the
// vault key, so it could seal a valid record; it can't sign one as a writer).
//
// Signed bytes (fixture protocol/fixtures/vault/record-signatures.json; Go:
// protocol.VaultRecordSig): these lines joined by "\n":
//   paddock.vault.record.v1, vaultId, keyGeneration (0 if absent), id,
//   revision, updatedAt as Unix milliseconds, updatedBy, deleted (1|0),
//   hex SHA-256 of meta.box (empty if none), hex SHA-256 of secret.box.
// The boxes are already bound to vault, item, part, revision and generation
// by their AES-GCM additional data; the signature binds them to the writer.
//
// Wraps and access requests are not signed: anyone holding the vault key
// can give it away, so a wrap signature wouldn't protect anything.

extension VaultRecord {
    public static let signatureType = "paddock.vault.record.v1"

    /// Dates are signed as whole milliseconds; records are stamped that way.
    static func wholeMilliseconds(_ d: Date) -> Date {
        Date(timeIntervalSince1970: (d.timeIntervalSince1970 * 1000).rounded(.down) / 1000)
    }

    static func milliseconds(_ d: Date) -> Int64 { Int64((d.timeIntervalSince1970 * 1000).rounded()) }

    /// What the writer signs.
    public func signedBytes(vaultId: String, generation: Int) -> Data {
        func digest(_ s: Sealed?) -> String {
            guard let s else { return "" }
            return SHA256.hash(data: Data(s.box.utf8)).map { String(format: "%02x", $0) }.joined()
        }
        let lines = [Self.signatureType, vaultId, String(generation), id, String(revision), String(Self.milliseconds(updatedAt)),
                     updatedBy, deleted == true ? "1" : "0", digest(meta), digest(secret)]
        return Data(lines.joined(separator: "\n").utf8)
    }

    /// The signature verifies for this public key (65-byte X9.63).
    public func hasValidSignature(vaultId: String, generation: Int, publicKeyX963: Data) -> Bool {
        guard let sig, let der = Data(base64Encoded: sig), let s = try? P256.Signing.ECDSASignature(derRepresentation: der),
              let key = try? P256.Signing.PublicKey(x963Representation: publicKeyX963) else { return false }
        return key.isValidSignature(s, for: signedBytes(vaultId: vaultId, generation: generation))
    }
}

public enum VaultSignatureStatus: Sendable, Equatable {
    /// Signed by a key whose role may write the vault.
    case valid
    /// No signature: written before roles, or by an app too old to sign.
    case unsigned
    /// A signature that doesn't verify for its writer.
    case invalid
    /// Signed correctly, but by a key that isn't in the key set, or whose role can't write.
    case notAWriter
}

/// Who may write the vault, from a verified admin key set (SPEC §34.2).
public struct VaultWriters: Sendable {
    let writers: [String: Data] // keyId -> X9.63 public key, roles with vault write
    let known: [String: Data]
    /// Unsigned records are accepted only while every key in the set is an
    /// owner (a set from before roles: every device could write anyway, and
    /// the hub can't make a record without the vault key). As soon as any
    /// key has a narrower role, every change must be signed by a writer.
    public let acceptsUnsigned: Bool

    public init(keySet keys: [AdminKey]) {
        var w: [String: Data] = [:], k: [String: Data] = [:]
        for key in keys {
            guard let pk = Data(base64Encoded: key.publicKey) else { continue }
            k[key.keyId] = pk
            if RoleRights.of(key.role).vaultWrite { w[key.keyId] = pk }
        }
        writers = w; known = k
        acceptsUnsigned = keys.allSatisfy { AdminRole.effective($0.role) == AdminRole.owner }
    }

    public func status(of r: VaultRecord, vaultId: String, generation: Int) -> VaultSignatureStatus {
        guard r.sig != nil else { return .unsigned }
        guard let pk = known[r.updatedBy] else { return .notAWriter }
        guard r.hasValidSignature(vaultId: vaultId, generation: generation, publicKeyX963: pk) else { return .invalid }
        return writers[r.updatedBy] == nil ? .notAWriter : .valid
    }

    /// Whether a change made elsewhere may be applied.
    public func accepts(_ r: VaultRecord, vaultId: String, generation: Int) -> Bool {
        switch status(of: r, vaultId: vaultId, generation: generation) {
        case .valid: true
        case .unsigned: acceptsUnsigned
        case .invalid, .notAWriter: false
        }
    }
}

extension UnlockedVault {
    /// Ids of records written by `keyId` that aren't signed yet (after put,
    /// delete, restore or changeKey).
    public func unsignedRecords(by keyId: String) -> [String] {
        document.items.filter { $0.updatedBy == keyId && $0.sig == nil }.map(\.id)
    }

    /// Signs every record this device wrote and hasn't signed yet, with one
    /// presence check (`signAll` is AdminSigner.signAll). Call before saving.
    public mutating func signRecords(by keyId: String, signAll: ([Data]) async throws -> [Data]) async throws {
        let idx = document.items.indices.filter { document.items[$0].updatedBy == keyId && document.items[$0].sig == nil }
        guard !idx.isEmpty else { return }
        let bytes = idx.map { document.items[$0].signedBytes(vaultId: document.vaultId, generation: document.generation) }
        let sigs = try await signAll(bytes)
        guard sigs.count == idx.count else { throw VaultError.malformed("signing returned \(sigs.count) signatures for \(idx.count) records") }
        for (i, s) in zip(idx, sigs) { document.items[i].sig = s.base64EncodedString() }
    }

    /// Every record's signature status (for showing who wrote what, and
    /// records nobody allowed could have written).
    public func signatureStatus(writers: VaultWriters) -> [String: VaultSignatureStatus] {
        Dictionary(uniqueKeysWithValues: document.items.map { ($0.id, writers.status(of: $0, vaultId: document.vaultId, generation: document.generation)) })
    }

    /// `merge`, applying only changes `writers` accepts: a record from
    /// `other` that would replace (or add to) this copy needs a writer's
    /// signature. Returns the ids of the changes refused (kept as they are here).
    @discardableResult
    public mutating func merge(_ other: VaultDocument, writers: VaultWriters) throws -> [String] {
        guard other.vaultId == document.vaultId else { throw VaultError.malformed("a different vault") }
        guard other.generation == document.generation else { throw VaultError.keyChanged }
        let mine = Dictionary(uniqueKeysWithValues: document.items.map { ($0.id, $0) })
        var filtered = other
        var refused: [String] = []
        filtered.items = other.items.compactMap { r in
            if let m = mine[r.id], (m.revision, m.updatedAt) >= (r.revision, r.updatedAt) { return r } // loses anyway
            if writers.accepts(r, vaultId: other.vaultId, generation: other.generation) { return r }
            refused.append(r.id)
            return mine[r.id]
        }
        try merge(filtered)
        return refused
    }
}
