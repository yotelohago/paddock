import Foundation
import PaddockProtocol

/// Verifies signed admin key sets the way agents do (SPEC §10, §34.2), so an
/// app can know every device's role from signatures instead of from the
/// hub's word: signed by a key of the set trusted now, for this hub, newer,
/// well formed (access and groups included, SPEC §34.4), and allowed by the
/// role and access rules (KeySetRules). The signature covers the payload's
/// bytes; fields this version doesn't know are ignored when decoding, so a
/// newer app's set still verifies (a set re-built from the decoded payload
/// loses them, which the hub refuses for access and groups: 409).
///
/// Trust starts from a set the app already trusts (for example the first
/// signed set it saw that lists its own key, like the agents' trust on first
/// key), then follows each newer set from GET /api/v1/admin-devices/keysets.
public enum KeySetVerifier {
    public enum Failure: Error, Equatable, Sendable {
        case malformed(String)
        case unknownSigner
        case badSignature
        case wrongHub
        case notNewer
        case rule(KeySetRuleError)
    }

    /// Verifies `signed` against the keys (and groups, SPEC §34.4) trusted
    /// now and returns its payload. Pass the groups of the set `current`
    /// comes from: a device leaving a hub must leave them as they were.
    public static func verify(_ signed: Signed, current: [AdminKey], groups: [AccessGroup]? = nil, currentVersion: Int,
                              hubId: String) throws(Failure) -> KeySetPayload {
        guard let signer = current.first(where: { $0.keyId == signed.keyId }) else { throw .unknownSigner }
        guard CommandSigning.verify(signed, publicKey: signer.publicKey) else { throw .badSignature }
        guard let raw = Data(base64Encoded: signed.payload),
              let p = try? PaddockJSON.makeDecoder().decode(KeySetPayload.self, from: raw) else { throw .malformed("payload") }
        guard p.t == KeySetPayload.type, p.version >= 1 else { throw .malformed("type or version") }
        for k in p.keys {
            guard let pk = Data(base64Encoded: k.publicKey), pk.count == 65, KeyID.of(pk) == k.keyId else {
                throw .malformed("key \(k.keyId.prefix(8)) doesn't match its public key")
            }
        }
        guard p.hubId == hubId else { throw .wrongHub }
        guard p.version > currentVersion else { throw .notNewer }
        if let e = KeySetRules.check(current: current, currentGroups: groups, next: p.keys, nextGroups: p.groups, signer: signed.keyId) {
            throw .rule(e)
        }
        return p
    }

    /// Follows a chain of newer sets (oldest first) from the trusted one; the
    /// result is the newest verified set, or nil if `chain` is empty. Stops
    /// at the first set that doesn't verify.
    public static func follow(_ chain: [Signed], from current: [AdminKey], groups: [AccessGroup]? = nil, version: Int,
                              hubId: String) throws(Failure) -> KeySetPayload? {
        var keys = current, gs = groups, v = version
        var last: KeySetPayload?
        for s in chain {
            let p = try verify(s, current: keys, groups: gs, currentVersion: v, hubId: hubId)
            keys = p.keys; gs = p.groups; v = p.version; last = p
        }
        return last
    }
}
