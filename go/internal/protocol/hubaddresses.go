package protocol

import "time"

// Hub addresses (SPEC §4.3): every address on which the hub presents its own
// pinned key, so an agent whose enrolled address stops working (a laptop hub
// left home, its .local name no longer resolves) can reach it another way.
// The list travels over the pinned, authenticated connection; the agent
// checks the same pin on every address.

const (
	// TypeHubAddresses (hub -> agent): the list again, when it changes.
	TypeHubAddresses = "hubAddresses"

	HubAddressPublic  = "public"  // public mode: a certificate issued for the hub's own key
	HubAddressTailnet = "tailnet" // the embedded Tailscale node, or the host's own Tailscale addresses
	HubAddressLAN     = "lan"     // the hub's mDNS name and private LAN addresses

	// MaxHubAddresses is the most a hub sends (and an agent keeps).
	MaxHubAddresses = 8
)

// HubAddress is one address: https://host[:port] (http:// only for loopback).
type HubAddress struct {
	URL  string `json:"url"`
	Kind string `json:"kind"` // public | tailnet | lan
}

// HubAddresses is the hubAddresses message.
type HubAddresses struct {
	Addresses []HubAddress `json:"addresses"`
}

// SameHubAddresses reports whether two lists are equal, order included.
func SameHubAddresses(a, b []HubAddress) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// HubInfo is GET /api/v1/hub (protocol/schema/hubInfo.schema.json). The
// hub writes it field by field (a device waiting for approval gets a subset);
// this mirror is for clients and tests.
type HubInfo struct {
	HubID             string       `json:"hubId"`
	Fingerprint       string       `json:"fingerprint"`
	PublicURL         *string      `json:"publicURL,omitempty"`
	AdminKeys         []AdminKey   `json:"adminKeys"`
	Version           string       `json:"version,omitempty"`
	SchemaVersion     *int         `json:"schemaVersion,omitempty"`
	LastUpgradeCopyAt *time.Time   `json:"lastUpgradeCopyAt,omitempty"`
	MCPEnabled        *bool        `json:"mcpEnabled,omitempty"`
	AdminKeyID        string       `json:"adminKeyId,omitempty"`
	Role              string       `json:"role,omitempty"`
	Scopes            []string     `json:"scopes,omitempty"`
	Status            string       `json:"status,omitempty"`
	RoleHint          string       `json:"roleHint,omitempty"`
	Addresses         []HubAddress `json:"addresses,omitempty"`
	// Name: the hub's own name (hub settings), "" without one. Sent to
	// approved devices by hubs that keep a name; absent from older hubs and
	// for devices waiting for approval.
	Name *string `json:"name,omitempty"`
}
