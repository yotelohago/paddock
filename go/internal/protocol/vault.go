package protocol

import "time"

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
