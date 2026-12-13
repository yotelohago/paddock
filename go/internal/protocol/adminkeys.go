package protocol

import "time"

// Admin key set (SPEC §4.1, §10): which admin Macs agents trust to run
// commands. A change is a numbered set signed by a key the agent already
// trusts; the hub only stores and relays it, so it can never add a key.

const (
	KeySetPayloadType       = "paddock.keyset.v1"
	TypeAdminKeys           = "adminKeys"            // hub -> agent: a new signed key set
	TypeAdminDevicesChanged = "adminDevices.changed" // hub -> admin: the device list changed
)

// KeySetPayload is what an admin signs: the complete list of trusted keys.
// Version increases by one with every change, so an old set can't be replayed.
type KeySetPayload struct {
	T        string     `json:"t"`
	HubID    string     `json:"hubId"`
	Version  int        `json:"version"`
	Keys     []AdminKey `json:"keys"`
	IssuedAt time.Time  `json:"issuedAt"`
}

// AdminKeysUpdate carries a signed key set to an agent.
type AdminKeysUpdate struct {
	KeySet Signed `json:"keySet"`
}

const (
	DeviceApproved = "approved"
	DevicePending  = "pending"
	DeviceRevoked  = "revoked"
)

// AdminDevice is a paired admin Mac as the hub sees it.
type AdminDevice struct {
	KeyID      string     `json:"keyId"`
	PublicKey  string     `json:"publicKey"`
	DeviceName string     `json:"deviceName"`
	Status     string     `json:"status"` // approved | pending | revoked
	CreatedAt  time.Time  `json:"createdAt"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// AdminDevices is GET /api/v1/admin-devices and the adminDevices.changed event.
// KeySetVersion 0 means no signed set yet (the first paired Mac only).
type AdminDevices struct {
	KeySetVersion int           `json:"keySetVersion"`
	Devices       []AdminDevice `json:"devices"`
}

// PublishedTestKeyIDs are the admin keys of the signing test vectors in
// protocol/fixtures/signing: their private keys are public, so a hub never
// accepts them as an admin Mac's key.
var PublishedTestKeyIDs = map[string]bool{
	"417f2c30990867ca1839e5b6ae927999": true,
	"f910a1a5d3f655e65094e1d1281bf262": true,
}
