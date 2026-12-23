package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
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

// VaultHistory is GET /api/v1/vault/history (owners only): the earlier
// revisions the hub keeps (newest first, at most 10), without their
// documents, so an owner can roll back a destructive save.
type VaultHistory struct {
	// Revision is the current one.
	Revision  int             `json:"revision"`
	Revisions []VaultRevision `json:"revisions"`
}

// VaultRevision describes one kept revision.
type VaultRevision struct {
	Revision int        `json:"revision"`
	SavedAt  *time.Time `json:"savedAt,omitempty"`
	// SavedBy: the admin key id that saved it (absent: the static token, or
	// saved before the hub kept it).
	SavedBy       *string `json:"savedBy,omitempty"`
	Items         int     `json:"items"`
	Wraps         int     `json:"wraps"`
	KeyGeneration int     `json:"keyGeneration"`
}

// VaultRollbackRequest is POST /api/v1/vault/rollback (owners only, with
// If-Match: the current revision): store that kept revision's document
// again, as a new revision.
type VaultRollbackRequest struct {
	Revision int `json:"revision"`
}

// VaultRecordSigType is the first line of a vault record's signed bytes.
const VaultRecordSigType = "paddock.vault.record.v1"

// VaultRecordSig is the part of a vault record (an item in the encrypted
// document) that its writer signs (SPEC §34.2). The hub stores the
// document as is; this is here so every implementation signs the same bytes
// (fixture vault/record-signatures.json).
type VaultRecordSig struct {
	ID        string    `json:"id"`
	Revision  int       `json:"revision"`
	UpdatedAt time.Time `json:"updatedAt"`
	UpdatedBy string    `json:"updatedBy"`
	Deleted   bool      `json:"deleted,omitempty"`
	Meta      *struct {
		Box string `json:"box"`
	} `json:"meta,omitempty"`
	Secret *struct {
		Box string `json:"box"`
	} `json:"secret,omitempty"`
	Sig string `json:"sig,omitempty"`
}

// SignedBytes: the lines a record's writer signs, joined by "\n".
func (r VaultRecordSig) SignedBytes(vaultID string, generation int) []byte {
	box := func(b *struct {
		Box string `json:"box"`
	}) string {
		if b == nil {
			return ""
		}
		s := sha256.Sum256([]byte(b.Box))
		return hex.EncodeToString(s[:])
	}
	del := "0"
	if r.Deleted {
		del = "1"
	}
	return []byte(strings.Join([]string{VaultRecordSigType, vaultID, strconv.Itoa(generation), r.ID, strconv.Itoa(r.Revision),
		strconv.FormatInt(r.UpdatedAt.UnixMilli(), 10), r.UpdatedBy, del, box(r.Meta), box(r.Secret)}, "\n"))
}
