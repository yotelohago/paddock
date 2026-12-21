package protocol

import (
	"encoding/json"
	"time"
)

// TypeVaultChanged: hub → admin, the vault document was saved (SPEC §17).
// Admin apps fetch it again; the event itself carries nothing secret.
const TypeVaultChanged = "vault.changed"

// VaultChanged is the vault.changed event.
type VaultChanged struct {
	// Revision is the hub's revision of the stored document.
	Revision  int       `json:"revision"`
	UpdatedAt time.Time `json:"updatedAt"`
	// UpdatedBy: admin key id of the device that saved it, when known.
	UpdatedBy *string `json:"updatedBy,omitempty"`
	// Requests: devices asking for access that don't have it yet.
	Requests int `json:"requests"`
}

// VaultFile is GET /api/v1/vault: the stored document and its revision.
// Restricted: the caller's device has no wrap in the vault, so the hub left
// the items (and every field it doesn't know) out of the document; the
// device can still ask for access or open it with the recovery key.
type VaultFile struct {
	Revision   int             `json:"revision"`
	Document   json.RawMessage `json:"document"`
	Restricted bool            `json:"restricted,omitempty"`
}
