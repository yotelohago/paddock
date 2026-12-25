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
	// Groups (SPEC §34.4): named lists of machines that grants refer to.
	// Absent (nil) and empty are kept apart: an app that knows groups
	// always writes them once a set has any (see DroppedAccess).
	Groups []AccessGroup `json:"groups,omitzero"`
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
	// Role in the latest signed key set (approved devices only; absent
	// otherwise). An approved device of a hub without a signed set is owner.
	Role string `json:"role,omitempty"`
	// Pending devices: the verification code (16 hex characters) of the key and this
	// hub (signing.VerificationCode), for clients that can't compute it.
	// Apps compute it themselves from PublicKey instead of trusting this.
	VerificationCode string `json:"verificationCode,omitempty"`
	// Pending devices: the role the owner who made the pairing code had in
	// mind (a hint for the approver's role picker, never a grant).
	RoleHint string `json:"roleHint,omitempty"`
}

// AdminDevices is GET /api/v1/admin-devices and the adminDevices.changed event.
// KeySetVersion 0 means no signed set yet (the first paired Mac only).
type AdminDevices struct {
	KeySetVersion int           `json:"keySetVersion"`
	Devices       []AdminDevice `json:"devices"`
	// KeySet is the latest signed key set (absent at version 0), so apps can
	// verify roles themselves instead of trusting the hub's list.
	KeySet *Signed `json:"keySet,omitempty"`
}

// KeySets is GET /api/v1/admin-devices/keysets?after=N: every signed key set
// with a version above N, oldest first, so an app can follow the chain from
// the last set it verified.
type KeySets struct {
	KeySets []Signed `json:"keySets"`
}

// PairingCodeRequest is POST /api/v1/admin-devices/pairing-code (manageAccess
// only): a one-time code to pair another device, with an optional role hint.
type PairingCodeRequest struct {
	Role string `json:"role,omitempty"`
}

// PairingCode is its answer. Code is shown once (only a salted hash is kept).
type PairingCode struct {
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expiresAt"`
	Role      string    `json:"role,omitempty"`
}

// PublishedTestKeyIDs are the admin keys of the signing test vectors in
// protocol/fixtures/signing: their private keys are public, so a hub never
// accepts them as an admin Mac's key.
var PublishedTestKeyIDs = map[string]bool{
	"417f2c30990867ca1839e5b6ae927999": true,
	"f910a1a5d3f655e65094e1d1281bf262": true,
}
