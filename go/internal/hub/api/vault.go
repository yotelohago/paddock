package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/yotelohago/paddock/go/internal/hub/store"
)

// The vault (SPEC §17) is encrypted on admin Macs; the hub stores the
// ciphertext document as an opaque blob with a revision, so every admin Mac
// sees the same vault and hub backups include it. A write must name the
// revision it is based on (If-Match): a stale write gets 412, and the Mac
// fetches, merges per item and tries again. The hub can't read any of it.

const (
	maxVaultBytes = 8 << 20
	vaultFile     = "vault.json"
)

type vaultFileJSON struct {
	Revision int             `json:"revision"`
	Document json.RawMessage `json:"document"`
}

// VaultStore keeps the vault document in the hub's data directory.
type VaultStore struct {
	Dir string
	mu  sync.Mutex
}

func (v *VaultStore) path() string { return filepath.Join(v.Dir, vaultFile) }

func (v *VaultStore) load() (vaultFileJSON, error) {
	b, err := os.ReadFile(v.path())
	if errors.Is(err, os.ErrNotExist) {
		return vaultFileJSON{}, nil
	}
	if err != nil {
		return vaultFileJSON{}, err
	}
	var f vaultFileJSON
	if err := json.Unmarshal(b, &f); err != nil {
		return vaultFileJSON{}, fmt.Errorf("%s: %w", vaultFile, err)
	}
	return f, nil
}

func (s *Server) vaultRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/vault", s.admin(s.getVault))
	mux.Handle("PUT /api/v1/vault", s.admin(s.putVault))
	mux.Handle("POST /api/v1/vault/events", s.admin(s.vaultEvent))
}

func (s *Server) getVault(w http.ResponseWriter, r *http.Request) {
	if s.Vault == nil {
		writeError(w, http.StatusNotImplemented, "the vault isn't available on this hub")
		return
	}
	s.Vault.mu.Lock()
	f, err := s.Vault.load()
	s.Vault.mu.Unlock()
	if err != nil {
		internalError(w, err)
		return
	}
	if f.Revision == 0 {
		writeError(w, http.StatusNotFound, "no vault yet")
		return
	}
	w.Header().Set("ETag", strconv.Itoa(f.Revision))
	writeJSON(w, http.StatusOK, f)
}

// minimal shape check: the hub can't decrypt, but refuses obvious garbage.
type vaultShape struct {
	Format  int               `json:"format"`
	VaultID string            `json:"vaultId"`
	Items   []json.RawMessage `json:"items"`
	Wraps   []json.RawMessage `json:"wraps"`
}

func (s *Server) putVault(w http.ResponseWriter, r *http.Request) {
	if s.Vault == nil {
		writeError(w, http.StatusNotImplemented, "the vault isn't available on this hub")
		return
	}
	base, err := strconv.Atoi(r.Header.Get("If-Match"))
	if err != nil || base < 0 {
		writeError(w, http.StatusPreconditionRequired, "If-Match: the revision this vault is based on (0 for a new vault)")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxVaultBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body")
		return
	}
	if len(body) > maxVaultBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "the vault is larger than 8 MB")
		return
	}
	var shape vaultShape
	if json.Unmarshal(body, &shape) != nil || shape.Format != 1 || shape.VaultID == "" || shape.Items == nil || len(shape.Wraps) == 0 {
		writeError(w, http.StatusBadRequest, "not a vault document (format 1, vaultId, items, at least one key wrap)")
		return
	}
	s.Vault.mu.Lock()
	defer s.Vault.mu.Unlock()
	cur, err := s.Vault.load()
	if err != nil {
		internalError(w, err)
		return
	}
	if base != cur.Revision {
		w.Header().Set("ETag", strconv.Itoa(cur.Revision))
		writeError(w, http.StatusPreconditionFailed, "the vault changed on the hub: fetch, merge and try again")
		return
	}
	if cur.Revision > 0 {
		var old vaultShape
		if json.Unmarshal(cur.Document, &old) == nil && old.VaultID != shape.VaultID {
			writeError(w, http.StatusConflict, "this hub already has a different vault")
			return
		}
	}
	next := vaultFileJSON{Revision: cur.Revision + 1, Document: body}
	b, _ := json.Marshal(next)
	tmp := s.Vault.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		internalError(w, err)
		return
	}
	if err := os.Rename(tmp, s.Vault.path()); err != nil {
		internalError(w, err)
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	summary := fmt.Sprintf("vault saved (revision %d, %d items)", next.Revision, len(shape.Items))
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "vault.update", Targets: []string{}, Summary: &summary})
	w.Header().Set("ETag", strconv.Itoa(next.Revision))
	writeJSON(w, http.StatusOK, map[string]int{"revision": next.Revision})
}

// vaultEvent records a reveal, copy or use (ssh-agent) of a secret: who, which item, when.
// Never the value (the hub never has it).
func (s *Server) vaultEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action    string  `json:"action"` // reveal | copy | use (loaded into ssh-agent)
		ItemID    string  `json:"itemId"`
		MachineID *string `json:"machineId,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	if (req.Action != "reveal" && req.Action != "copy" && req.Action != "use") || req.ItemID == "" || len(req.ItemID) > 64 {
		writeError(w, http.StatusBadRequest, "action must be reveal, copy or use, with an itemId")
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	targets := []string{}
	if req.MachineID != nil {
		targets = append(targets, *req.MachineID)
	}
	summary := "vault item " + req.ItemID
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "vault." + req.Action, Targets: targets, Summary: &summary})
	w.WriteHeader(http.StatusNoContent)
}
