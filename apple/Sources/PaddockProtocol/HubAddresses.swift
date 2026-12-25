import Foundation

// Hub addresses (SPEC §4.3): every address on which the hub presents its own
// pinned key. Agents get them in welcome and in hubAddresses, and fall back
// between them; GET /api/v1/hub returns the same list, so Add Machine can
// offer the hub's Tailscale address first.

/// public: public mode (a certificate issued for the hub's own key);
/// tailnet: the hub's Tailscale node or its host's Tailscale addresses;
/// lan: its mDNS name and private LAN addresses. A kind this build doesn't
/// know reads as `unknown`; treat it as lan.
public enum HubAddressKind: String, LenientStringEnum {
    case publicURL = "public", tailnet, lan, unknown
    public static var unknownCase: Self { .unknown }
}

public struct HubAddress: Codable, Sendable, Hashable {
    /// https://host[:port] (http:// only for loopback).
    public var url: String
    public var kind: HubAddressKind
    public init(url: String, kind: HubAddressKind) { self.url = url; self.kind = kind }
}

/// hubAddresses (hub -> agent): the list again, when it changes.
public struct HubAddressesUpdate: Codable, Sendable, Hashable {
    public static let maxCount = 8
    public var addresses: [HubAddress]
    public init(addresses: [HubAddress]) { self.addresses = addresses }
}
