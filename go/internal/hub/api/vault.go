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
	"strings"
	"sync"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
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

// The public parts the hub reads for events and notifications: who has a
// wrap, who asks for one. Never anything secret.
type vaultAccessShape struct {
	Wraps []struct {
		Kind  string `json:"kind"`
		KeyID string `json:"keyId"`
	} `json:"wraps"`
	Requests []struct {
		KeyID      string `json:"keyId"`
		DeviceName string `json:"deviceName"`
	} `json:"requests"`
}

type vaultRequest struct{ keyID, device string }

// openRequests: requests from devices without a wrap yet.
func openRequests(doc []byte) []vaultRequest {
	var a vaultAccessShape
	if json.Unmarshal(doc, &a) != nil {
		return nil
	}
	has := map[string]bool{}
	for _, w := range a.Wraps {
		if w.Kind == "secureEnclave" && w.KeyID != "" {
			has[w.KeyID] = true
		}
	}
	var out []vaultRequest
	for _, r := range a.Requests {
		if r.KeyID != "" && !has[r.KeyID] {
			out = append(out, vaultRequest{r.KeyID, r.DeviceName})
		}
	}
	return out
}

// adminKeyID: the admin key id behind a paired device's token ("" for the static token).
func (s *Server) adminKeyID(r *http.Request) string {
	id, secret, ok := auth.ParseToken(auth.PrefixAdmin, auth.BearerToken(r))
	if !ok {
		return ""
	}
	tok, err := s.Store.GetAdminToken(r.Context(), id)
	if err != nil || tok.RevokedAt != nil || !auth.Verify(tok.TokenRecord, secret) {
		return ""
	}
	return tok.KeyID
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
	s.vaultSaved(r, cur.Document, body, next.Revision)
	w.Header().Set("ETag", strconv.Itoa(next.Revision))
	writeJSON(w, http.StatusOK, map[string]int{"revision": next.Revision})
}

// vaultSaved tells the admin apps (vault.changed) and, for a device that
// just asked for access, the notification channels (unless turned off).
func (s *Server) vaultSaved(r *http.Request, before, after []byte, revision int) {
	now := s.Clock.Now()
	open := openRequests(after)
	if s.Bus != nil {
		ev := protocol.VaultChanged{Revision: revision, UpdatedAt: now, Requests: len(open)}
		if k := s.adminKeyID(r); k != "" {
			ev.UpdatedBy = &k
		}
		s.Bus.Publish(protocol.TypeVaultChanged, ev)
	}
	if s.Notify == nil || (s.Settings != nil && !s.Settings.Get().NotifiesVaultRequests()) {
		return
	}
	asked := map[string]bool{}
	for _, q := range openRequests(before) {
		asked[q.keyID] = true
	}
	for _, q := range open {
		if !asked[q.keyID] {
			s.Notify.Enqueue(notify.Event{Kind: notify.KindVaultRequest, Device: q.device, KeyID: q.keyID, At: now})
		}
	}
}

// vaultEvent records a reveal, copy or use (ssh-agent) of a secret: who, which item, when.
// Never the value (the hub never has it).
func (s *Server) vaultEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// reveal | copy | use (loaded into ssh-agent), with an itemId;
		// removeAccess (a device's wrap removed), with its keyId;
		// changeKey (a new vault key), with the generation, and the keyId of a device removed with it.
		Action     string  `json:"action"`
		ItemID     string  `json:"itemId"`
		MachineID  *string `json:"machineId,omitempty"`
		KeyID      string  `json:"keyId,omitempty"`
		DeviceName string  `json:"deviceName,omitempty"`
		Generation int     `json:"generation,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	device := strings.Join(strings.Fields(req.DeviceName), " ")
	if len(device) > 100 || len(req.KeyID) > 64 || req.Generation < 0 {
		writeError(w, http.StatusBadRequest, "deviceName or keyId too long")
		return
	}
	var summary string
	switch req.Action {
	case "reveal", "copy", "use":
		if req.ItemID == "" || len(req.ItemID) > 64 {
			writeError(w, http.StatusBadRequest, "reveal, copy and use need an itemId")
			return
		}
		summary = "vault item " + req.ItemID
	case "removeAccess":
		if req.KeyID == "" {
			writeError(w, http.StatusBadRequest, "removeAccess needs the device's keyId")
			return
		}
		summary = fmt.Sprintf("vault access removed: %s (admin key %s)", orKey(device), short(req.KeyID))
	case "changeKey":
		summary = "vault key changed"
		if req.Generation > 0 {
			summary += fmt.Sprintf(" (generation %d)", req.Generation)
		}
		if req.KeyID != "" {
			summary += fmt.Sprintf(" after removing %s (admin key %s)", orKey(device), short(req.KeyID))
		}
	default:
		writeError(w, http.StatusBadRequest, "action must be reveal, copy, use, removeAccess or changeKey")
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	targets := []string{}
	if req.MachineID != nil {
		targets = append(targets, *req.MachineID)
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "vault." + req.Action, Targets: targets, Summary: &summary})
	w.WriteHeader(http.StatusNoContent)
}

func short(keyID string) string { return keyID[:min(8, len(keyID))] }

func orKey(device string) string {
	if device == "" {
		return "a device"
	}
	return device
}
