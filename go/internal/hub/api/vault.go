package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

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
	// The revisions before the current one, so an owner can roll back a
	// destructive save (wiped items, removed wraps): a file next to
	// vault.json, the newest vaultHistoryKeep revisions up to
	// vaultHistoryBytes in all.
	vaultHistoryFile  = "vault-history.json"
	vaultHistoryKeep  = 10
	vaultHistoryBytes = 32 << 20
)

type vaultFileJSON struct {
	Revision int             `json:"revision"`
	Document json.RawMessage `json:"document"`
	// Restricted (responses only, never stored; see protocol.VaultFile).
	Restricted bool `json:"restricted,omitempty"`
	// RemovedKeys (stored, never sent): devices whose wrap a save removed.
	// Such a device may have kept the vault key, so it can't put its own
	// wrap back; only a device with access can (by allowing its request).
	RemovedKeys []string `json:"removedKeys,omitempty"`
	// SavedAt, SavedBy (stored, never sent): when and by which admin key
	// ("" the static token) this revision was saved, for the history.
	SavedAt time.Time `json:"savedAt,omitzero"`
	SavedBy string    `json:"savedBy,omitempty"`
}

// vaultHistoryJSON is vault-history.json: earlier revisions, newest first.
type vaultHistoryJSON struct {
	Revisions []vaultFileJSON `json:"revisions"`
}

// VaultStore keeps the vault document in the hub's data directory.
type VaultStore struct {
	Dir string
	mu  sync.Mutex
	// When each device without access was last audited (one line an hour).
	auditMu         sync.Mutex
	noAccessAudited map[string]time.Time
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

func (v *VaultStore) historyPath() string { return filepath.Join(v.Dir, vaultHistoryFile) }

func (v *VaultStore) loadHistory() (vaultHistoryJSON, error) {
	var h vaultHistoryJSON
	b, err := os.ReadFile(v.historyPath())
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("%s: %w", vaultHistoryFile, err)
	}
	return h, nil
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// store makes next the stored vault and keeps cur (the revision it
// replaces) in the history. Callers hold v.mu.
func (v *VaultStore) store(cur, next vaultFileJSON) error {
	if cur.Revision > 0 {
		h, err := v.loadHistory()
		if err != nil {
			return err
		}
		cur.Restricted = false
		kept := []vaultFileJSON{cur}
		size := len(cur.Document)
		for _, r := range h.Revisions {
			if len(kept) == vaultHistoryKeep || size+len(r.Document) > vaultHistoryBytes || r.Revision >= cur.Revision {
				continue
			}
			kept = append(kept, r)
			size += len(r.Document)
		}
		b, err := json.Marshal(vaultHistoryJSON{Revisions: kept})
		if err != nil {
			return err
		}
		if err := writeFileAtomic(v.historyPath(), b); err != nil {
			return err
		}
	}
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return writeFileAtomic(v.path(), b)
}

func (s *Server) vaultRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/vault", s.admin(protocol.ScopeVaultBlob, s.getVault))
	mux.Handle("PUT /api/v1/vault", s.admin(protocol.ScopeVaultBlob, s.putVault))
	mux.Handle("POST /api/v1/vault/events", s.admin(protocol.ScopeVaultBlob, s.vaultEvent))
	// Earlier revisions and rolling back to one: owners only (SPEC §34.2).
	mux.Handle("GET /api/v1/vault/history", s.admin(protocol.ScopeManageAccess, s.vaultHistory))
	mux.Handle("POST /api/v1/vault/rollback", s.admin(protocol.ScopeManageAccess, s.vaultRollback))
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
	// Only the static token reads the stored document as is; a device
	// needs its own wrap in it, and a caller that is neither gets nothing.
	k, device, ok := vaultCaller(w, r)
	if !ok {
		return
	}
	if device && !hasVaultAccess(f.Document, k) {
		doc, err := restrictedVaultDocument(f.Document)
		if err != nil {
			internalError(w, err)
			return
		}
		f.Document, f.Restricted = doc, true
		w.Header().Set("X-Paddock-Vault-Access", "none")
		s.auditNoVaultAccess(r, k, "vault read without access")
	}
	w.Header().Set("ETag", strconv.Itoa(f.Revision))
	writeJSON(w, http.StatusOK, protocol.VaultFile{Revision: f.Revision, Document: f.Document, Restricted: f.Restricted})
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

// vaultCaller is who reads or writes the vault: a paired device (its admin
// key id, device true) or the static admin token (device false), which isn't
// a device: it is the hub owner's credential and keeps full access, like
// every other admin endpoint. Anything else is refused (403), so a caller
// that couldn't be resolved is never treated as the static token.
func vaultCaller(w http.ResponseWriter, r *http.Request) (keyID string, device, ok bool) {
	p := principal(r)
	if p.Static() {
		return "", false, true
	}
	if k, ok := p.Device(); ok {
		return k, true, true
	}
	writeError(w, http.StatusForbidden, "no admin device behind this token")
	return "", false, false
}

// hasVaultAccess: the stored document has a Secure Enclave wrap for this
// device, or none at all (nothing to restrict).
func hasVaultAccess(doc []byte, keyID string) bool {
	var a vaultAccessShape
	if json.Unmarshal(doc, &a) != nil {
		return false
	}
	any := false
	for _, w := range a.Wraps {
		if w.Kind == "secureEnclave" {
			any = true
			if w.KeyID == keyID {
				return true
			}
		}
	}
	return !any
}

// restrictedVaultDocument: what a device without access gets, enough to
// ask for access or open with the recovery key (wraps, requests, and the
// device list, holders, so a restored device keeps it), never the items.
// An allowlist: fields a newer app adds stay out too.
func restrictedVaultDocument(doc []byte) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{"items": json.RawMessage("[]")}
	for _, k := range []string{"format", "vaultId", "wraps", "requests", "holders", "updatedAt", "keyGeneration"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return json.Marshal(out)
}

const maxOwnAccessEntry = 16 << 10

// applyOwnAccessChanges takes the stored document and applies only the
// caller's own access request and its own Secure Enclave wrap from the body
// it sent, and with that wrap its own device-list entry (applyOwnHolder);
// every other field stays as stored. false: the body has neither.
func applyOwnAccessChanges(stored, body []byte, keyID string, mayAddWrap bool) ([]byte, bool, error) {
	var cur map[string]json.RawMessage
	if err := json.Unmarshal(stored, &cur); err != nil {
		return nil, false, err
	}
	var sent struct {
		Wraps    []json.RawMessage `json:"wraps"`
		Requests []json.RawMessage `json:"requests"`
	}
	if json.Unmarshal(body, &sent) != nil {
		return nil, false, nil
	}
	type entry struct {
		Kind  string `json:"kind"`
		KeyID string `json:"keyId"`
	}
	mine := func(raw json.RawMessage, wrap bool) bool {
		var e entry
		if len(raw) > maxOwnAccessEntry || json.Unmarshal(raw, &e) != nil || e.KeyID != keyID {
			return false
		}
		return !wrap || e.Kind == "secureEnclave"
	}
	var myWrap, myRequest json.RawMessage
	for _, w := range sent.Wraps {
		if mayAddWrap && mine(w, true) {
			myWrap = w
			break
		}
	}
	for _, q := range sent.Requests {
		if mine(q, false) {
			myRequest = q
			break
		}
	}
	if myWrap == nil && myRequest == nil {
		return nil, false, nil
	}
	list := func(key string, add json.RawMessage) error {
		var l []json.RawMessage
		if raw, ok := cur[key]; ok && string(raw) != "null" {
			if err := json.Unmarshal(raw, &l); err != nil {
				return err
			}
		}
		kept := l[:0]
		for _, e := range l {
			if !mine(e, key == "wraps") {
				kept = append(kept, e)
			}
		}
		b, err := json.Marshal(append(kept, add))
		cur[key] = b
		return err
	}
	if myWrap != nil {
		if err := list("wraps", myWrap); err != nil {
			return nil, false, err
		}
		if _, err := applyOwnHolder(cur, body, keyID, nil); err != nil {
			return nil, false, err
		}
	}
	if myRequest != nil {
		if err := list("requests", myRequest); err != nil {
			return nil, false, err
		}
	}
	b, err := json.Marshal(cur)
	return b, err == nil, err
}

// holderEntry is what the hub reads of a device-list entry (holders): the
// rest (sealed under the vault key, signed) is opaque to it and never logged.
type holderEntry struct {
	KeyID    string `json:"keyId"`
	Revision int    `json:"revision"`
	Removed  bool   `json:"removed"`
}

// applyOwnHolder puts the caller's own device-list entry from body into cur
// (the stored document) when the stored list has none for it or the sent
// one has a higher revision; every other entry stays as stored. removed:
// nil takes either kind, else only an entry with that removed flag.
// Clients check the entry (it opens with the vault key, who signed it);
// the hub only keeps a device from listing anyone but itself.
func applyOwnHolder(cur map[string]json.RawMessage, body []byte, keyID string, removed *bool) (bool, error) {
	var sent struct {
		Holders []json.RawMessage `json:"holders"`
	}
	if json.Unmarshal(body, &sent) != nil {
		return false, nil
	}
	var mine json.RawMessage
	var e holderEntry
	for _, raw := range sent.Holders {
		var x holderEntry
		if len(raw) <= maxOwnAccessEntry && json.Unmarshal(raw, &x) == nil && x.KeyID == keyID && x.Revision >= 1 &&
			(removed == nil || x.Removed == *removed) {
			mine, e = raw, x
			break
		}
	}
	if mine == nil {
		return false, nil
	}
	var stored []json.RawMessage
	if raw, ok := cur["holders"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &stored); err != nil {
			return false, err
		}
	}
	kept := make([]json.RawMessage, 0, len(stored)+1)
	for _, raw := range stored {
		var x holderEntry
		if json.Unmarshal(raw, &x) == nil && x.KeyID == keyID {
			if x.Revision >= e.Revision {
				return false, nil // the stored one is as new or newer
			}
			continue
		}
		kept = append(kept, raw)
	}
	b, err := json.Marshal(append(kept, mine))
	if err != nil {
		return false, err
	}
	cur["holders"] = b
	return true, nil
}

// listOwnHolder: a device with access whose role can't write lists itself
// (or records its own removal) in the device list. The body still has its
// own Secure Enclave wrap and a newer entry of its own; what is written is
// the stored document with that entry. false: the body isn't such a change.
func listOwnHolder(stored, body []byte, keyID string) ([]byte, bool, error) {
	var cur map[string]json.RawMessage
	if err := json.Unmarshal(stored, &cur); err != nil {
		return nil, false, err
	}
	var sent struct {
		Wraps []struct {
			Kind  string `json:"kind"`
			KeyID string `json:"keyId"`
		} `json:"wraps"`
	}
	if json.Unmarshal(body, &sent) != nil || !slices.ContainsFunc(sent.Wraps, func(w struct {
		Kind  string `json:"kind"`
		KeyID string `json:"keyId"`
	}) bool {
		return w.Kind == "secureEnclave" && w.KeyID == keyID
	}) {
		return nil, false, nil
	}
	ok, err := applyOwnHolder(cur, body, keyID, nil)
	if err != nil || !ok {
		return nil, false, err
	}
	b, err := json.Marshal(cur)
	return b, err == nil, err
}

// restoreShaped: body is what a device without access saves after opening
// the vault with the recovery key (or passphrase) and wrapping the vault key
// to itself: the restricted document it was given plus its own Secure
// Enclave wrap. Its items are empty (the restricted copy has none) or the
// stored ones, its key generation is the stored one, and its wraps are the
// stored ones (by kind and key id) plus exactly one of its own. Only then
// may it add its wrap (the hub can't check the wrap itself).
func restoreShaped(stored, body []byte, keyID string) bool {
	type doc struct {
		Items json.RawMessage `json:"items"`
		Wraps []struct {
			Kind  string `json:"kind"`
			KeyID string `json:"keyId"`
		} `json:"wraps"`
		KeyGeneration json.RawMessage `json:"keyGeneration"`
	}
	var old, sent doc
	if json.Unmarshal(stored, &old) != nil || json.Unmarshal(body, &sent) != nil {
		return false
	}
	same := func(a, b json.RawMessage) bool {
		var x, y any
		return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
	}
	if !same(sent.Items, json.RawMessage("[]")) && !same(sent.Items, old.Items) {
		return false
	}
	gen := func(raw json.RawMessage) json.RawMessage {
		if len(raw) == 0 || string(raw) == "null" {
			return json.RawMessage("0")
		}
		return raw
	}
	if !same(gen(sent.KeyGeneration), gen(old.KeyGeneration)) {
		return false
	}
	var want, got []string
	for _, w := range old.Wraps {
		want = append(want, w.Kind+"|"+w.KeyID)
	}
	want = append(want, "secureEnclave|"+keyID)
	for _, w := range sent.Wraps {
		got = append(got, w.Kind+"|"+w.KeyID)
	}
	slices.Sort(want)
	slices.Sort(got)
	return slices.Equal(want, got)
}

// withdrawOwnRequest: a device without access takes back its own pending
// access request (it leaves the hub, or no longer wants access). The body
// must be the document it was given with only its own request removed:
//   - the stored document has a request with the caller's key id;
//   - the body has no request and no wrap with the caller's key id;
//   - the body's wraps are the stored ones (by kind and key id), its other
//     requests are the stored ones (by key id);
//   - its items are empty (the restricted document's) or the stored ones;
//   - its keyGeneration, if any, is the stored one.
//
// What is written is the stored document minus that request; nothing else
// of the body is applied. false: the body isn't such a withdrawal.
func withdrawOwnRequest(stored, body []byte, keyID string) ([]byte, bool, error) {
	var cur map[string]json.RawMessage
	if err := json.Unmarshal(stored, &cur); err != nil {
		return nil, false, err
	}
	type entry struct {
		Kind  string `json:"kind"`
		KeyID string `json:"keyId"`
	}
	type doc struct {
		Items         json.RawMessage   `json:"items"`
		Wraps         []json.RawMessage `json:"wraps"`
		Requests      []json.RawMessage `json:"requests"`
		KeyGeneration json.RawMessage   `json:"keyGeneration"`
	}
	var old, sent doc
	if json.Unmarshal(stored, &old) != nil || json.Unmarshal(body, &sent) != nil {
		return nil, false, nil
	}
	ids := func(l []json.RawMessage, wrap bool) ([]string, bool) {
		out := make([]string, 0, len(l))
		for _, raw := range l {
			var e entry
			if json.Unmarshal(raw, &e) != nil {
				return nil, false
			}
			id := e.KeyID
			if wrap {
				id = e.Kind + "|" + e.KeyID
			}
			out = append(out, id)
		}
		slices.Sort(out)
		return out, true
	}
	same := func(a, b json.RawMessage) bool {
		var x, y any
		return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
	}
	oldReqs, ok1 := ids(old.Requests, false)
	sentReqs, ok2 := ids(sent.Requests, false)
	oldWraps, ok3 := ids(old.Wraps, true)
	sentWraps, ok4 := ids(sent.Wraps, true)
	if !ok1 || !ok2 || !ok3 || !ok4 || !slices.Contains(oldReqs, keyID) || slices.Contains(sentReqs, keyID) ||
		!slices.Equal(oldWraps, sentWraps) {
		return nil, false, nil
	}
	if want := slices.DeleteFunc(slices.Clone(oldReqs), func(k string) bool { return k == keyID }); !slices.Equal(want, sentReqs) {
		return nil, false, nil
	}
	if !same(sent.Items, json.RawMessage("[]")) && !same(sent.Items, old.Items) {
		return nil, false, nil
	}
	if sent.KeyGeneration != nil && !same(sent.KeyGeneration, old.KeyGeneration) {
		return nil, false, nil
	}
	kept := make([]json.RawMessage, 0, len(old.Requests))
	for _, raw := range old.Requests {
		var e entry
		json.Unmarshal(raw, &e)
		if e.KeyID != keyID {
			kept = append(kept, raw)
		}
	}
	if len(kept) == 0 {
		delete(cur, "requests")
	} else {
		b, err := json.Marshal(kept)
		if err != nil {
			return nil, false, err
		}
		cur["requests"] = b
	}
	b, err := json.Marshal(cur)
	return b, err == nil, err
}

// removeOwnWrap: a device gives up its own vault access (it leaves the hub,
// or its role no longer reads the vault). The stored document has the
// caller's Secure Enclave wrap and the body doesn't; what is written is the
// stored document minus that wrap (and the caller's request, if any), with
// the caller's own removal entry in the device list if the body has a newer
// one. Nothing else of the body is applied. false: the body isn't such a
// change.
func removeOwnWrap(stored, body []byte, keyID string) ([]byte, bool, error) {
	var cur map[string]json.RawMessage
	if err := json.Unmarshal(stored, &cur); err != nil {
		return nil, false, err
	}
	type entry struct {
		Kind  string `json:"kind"`
		KeyID string `json:"keyId"`
	}
	var sent struct {
		Wraps []entry `json:"wraps"`
	}
	if json.Unmarshal(body, &sent) != nil {
		return nil, false, nil
	}
	for _, w := range sent.Wraps {
		if w.Kind == "secureEnclave" && w.KeyID == keyID {
			return nil, false, nil
		}
	}
	drop := func(key string, wrap bool) (bool, error) {
		raw, ok := cur[key]
		if !ok || string(raw) == "null" {
			return false, nil
		}
		var l []json.RawMessage
		if err := json.Unmarshal(raw, &l); err != nil {
			return false, err
		}
		kept, found := make([]json.RawMessage, 0, len(l)), false
		for _, e := range l {
			var x entry
			if json.Unmarshal(e, &x) == nil && x.KeyID == keyID && (!wrap || x.Kind == "secureEnclave") {
				found = true
				continue
			}
			kept = append(kept, e)
		}
		b, err := json.Marshal(kept)
		cur[key] = b
		return found, err
	}
	had, err := drop("wraps", true)
	if err != nil || !had {
		return nil, false, err
	}
	if _, err := drop("requests", false); err != nil {
		return nil, false, err
	}
	removed := true
	if _, err := applyOwnHolder(cur, body, keyID, &removed); err != nil {
		return nil, false, err
	}
	b, err := json.Marshal(cur)
	return b, err == nil, err
}

// keyGeneration reads a document's key generation (absent: 0).
func keyGeneration(doc []byte) int {
	var d struct {
		KeyGeneration int `json:"keyGeneration"`
	}
	json.Unmarshal(doc, &d)
	return d.KeyGeneration
}

// keepStoredHolders: a full save from an app from before the device list
// has no holders. In the same key generation the stored list still holds
// (its entries are sealed for that generation): it is kept, so an old
// app's save doesn't drop it. After a key change it's left out (the old
// entries no longer open). The document is otherwise unchanged.
func keepStoredHolders(stored, body []byte) ([]byte, error) {
	var cur, next map[string]json.RawMessage
	if json.Unmarshal(stored, &cur) != nil || json.Unmarshal(body, &next) != nil {
		return body, nil
	}
	if h, ok := next["holders"]; ok && string(h) != "null" {
		return body, nil
	}
	h, ok := cur["holders"]
	if !ok || string(h) == "null" || keyGeneration(stored) != keyGeneration(body) {
		return body, nil
	}
	next["holders"] = h
	return json.Marshal(next)
}

// removedKeys carries the list of removed devices forward: a save that
// drops a device's wrap adds it, one that adds a wrap for it takes it out.
func removedKeys(cur vaultFileJSON, next []byte) []string {
	keys := func(doc []byte) map[string]bool {
		var a vaultAccessShape
		json.Unmarshal(doc, &a)
		m := map[string]bool{}
		for _, w := range a.Wraps {
			if w.Kind == "secureEnclave" && w.KeyID != "" {
				m[w.KeyID] = true
			}
		}
		return m
	}
	before, after := keys(cur.Document), keys(next)
	var out []string
	for _, k := range cur.RemovedKeys {
		if !after[k] {
			out = append(out, k)
		}
	}
	for k := range before {
		if !after[k] && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// auditNoVaultAccess: one audit line per device and hour.
func (s *Server) auditNoVaultAccess(r *http.Request, keyID, what string) {
	now := s.Clock.Now()
	s.Vault.auditMu.Lock()
	if s.Vault.noAccessAudited == nil {
		s.Vault.noAccessAudited = map[string]time.Time{}
	}
	last, seen := s.Vault.noAccessAudited[keyID]
	if seen && now.Sub(last) < time.Hour {
		s.Vault.auditMu.Unlock()
		return
	}
	s.Vault.noAccessAudited[keyID] = now
	s.Vault.auditMu.Unlock()
	actor := principal(r).Actor
	summary := fmt.Sprintf("%s (device admin key %s)", what, short(keyID))
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "vault.noAccess", Targets: []string{}, Summary: &summary})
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
	// Roles (SPEC §34.2): only a token with vault-write scope saves the
	// vault. Clients also verify each item's signature against the writer's
	// role, so this is the second line, not the only one.
	k, device, ok := vaultCaller(w, r)
	if !ok {
		return
	}
	writer := principal(r).Has(protocol.ScopeVaultWrite)
	if cur.Revision == 0 && !writer {
		writeError(w, http.StatusForbidden, "this device's role can't write the vault")
		return
	}
	withdrawn, left, listed := "", "", "" // the key id whose request was withdrawn / who removed its own wrap / who listed itself
	if cur.Revision > 0 {
		var old vaultShape
		if json.Unmarshal(cur.Document, &old) == nil && old.VaultID != shape.VaultID {
			writeError(w, http.StatusConflict, "this hub already has a different vault")
			return
		}
		// Never back to a key from before a key change: devices that had
		// the old key (a lost one included) could read what is saved next.
		if have, sent := keyGeneration(cur.Document), keyGeneration(body); sent < have {
			writeError(w, http.StatusConflict, fmt.Sprintf("this copy of the vault is from before a key change (key generation %d, the hub has %d): fetch the vault, open it again and retry", sent, have))
			return
		}
		// A device without access, or whose role can't write, can only ask
		// for access, add its own wrap (after opening the vault with the
		// recovery key), withdraw its own pending request, or remove its own
		// wrap (leaving the hub): those changes are applied to the stored
		// document; nothing else of its copy is.
		if device && (!writer || !hasVaultAccess(cur.Document, k)) {
			var merged []byte
			var ok bool
			var err error
			access := hasVaultAccess(cur.Document, k)
			if !access {
				// Its own wrap only on the recovery-key restore path, from
				// a role that reads the vault (an approved key: pending ones
				// have no scopes), and never back after a removal.
				mayWrap := principal(r).Has(protocol.ScopeVaultBlob) && !slices.Contains(cur.RemovedKeys, k) &&
					restoreShaped(cur.Document, body, k)
				merged, ok, err = applyOwnAccessChanges(cur.Document, body, k, mayWrap)
				if err == nil && !ok {
					if merged, ok, err = withdrawOwnRequest(cur.Document, body, k); ok {
						withdrawn = k
					}
				}
			}
			if err == nil && !ok && access {
				if merged, ok, err = removeOwnWrap(cur.Document, body, k); ok {
					left = k
				}
			}
			if err == nil && !ok && access {
				if merged, ok, err = listOwnHolder(cur.Document, body, k); ok {
					listed = k
				}
			}
			if err != nil {
				internalError(w, err)
				return
			}
			if !ok {
				if writer {
					s.auditNoVaultAccess(r, k, "vault write refused (no access)")
					writeError(w, http.StatusForbidden, "this device has no access to the vault")
				} else {
					s.auditNoVaultAccess(r, k, "vault write refused (role can't write)")
					writeError(w, http.StatusForbidden, "this device's role can't write the vault")
				}
				return
			}
			body = merged
			json.Unmarshal(body, &shape)
		} else if body, err = keepStoredHolders(cur.Document, body); err != nil {
			internalError(w, err)
			return
		}
	}
	next := vaultFileJSON{Revision: cur.Revision + 1, Document: body, RemovedKeys: removedKeys(cur, body), SavedAt: s.Clock.Now().UTC(), SavedBy: k}
	if err := s.Vault.store(cur, next); err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	action, summary := "vault.update", fmt.Sprintf("vault saved (revision %d, %d items)", next.Revision, len(shape.Items))
	if withdrawn != "" {
		action, summary = "vault.request.withdraw", fmt.Sprintf("vault access request withdrawn (device admin key %s, revision %d)", short(withdrawn), next.Revision)
	}
	if left != "" {
		action, summary = "vault.removeOwnAccess", fmt.Sprintf("device gave up its vault access (admin key %s, revision %d)", short(left), next.Revision)
	}
	if listed != "" {
		action, summary = "vault.listOwnAccess", fmt.Sprintf("device updated its own device-list entry (admin key %s, revision %d)", short(listed), next.Revision)
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: action, Targets: []string{}, Summary: &summary})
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
		if k, ok := principal(r).Device(); ok {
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

// vaultHistory lists the earlier revisions the hub keeps (newest first),
// without their documents.
func (s *Server) vaultHistory(w http.ResponseWriter, r *http.Request) {
	if s.Vault == nil {
		writeError(w, http.StatusNotImplemented, "the vault isn't available on this hub")
		return
	}
	s.Vault.mu.Lock()
	cur, err := s.Vault.load()
	var h vaultHistoryJSON
	if err == nil {
		h, err = s.Vault.loadHistory()
	}
	s.Vault.mu.Unlock()
	if err != nil {
		internalError(w, err)
		return
	}
	out := protocol.VaultHistory{Revision: cur.Revision, Revisions: []protocol.VaultRevision{}}
	for _, f := range h.Revisions {
		out.Revisions = append(out.Revisions, vaultRevisionInfo(f))
	}
	writeJSON(w, http.StatusOK, out)
}

func vaultRevisionInfo(f vaultFileJSON) protocol.VaultRevision {
	var d struct {
		Items         []json.RawMessage `json:"items"`
		Wraps         []json.RawMessage `json:"wraps"`
		KeyGeneration int               `json:"keyGeneration"`
	}
	json.Unmarshal(f.Document, &d)
	v := protocol.VaultRevision{Revision: f.Revision, Items: len(d.Items), Wraps: len(d.Wraps), KeyGeneration: d.KeyGeneration}
	if !f.SavedAt.IsZero() {
		at := f.SavedAt
		v.SavedAt = &at
	}
	if f.SavedBy != "" {
		by := f.SavedBy
		v.SavedBy = &by
	}
	return v
}

// vaultRollback makes an earlier revision's document the vault again, as a
// new revision (If-Match: the current one). The revision it replaces goes
// to the history, so a rollback can be undone the same way. A device whose
// wrap the old document has gets its access back: that is the owner's call.
func (s *Server) vaultRollback(w http.ResponseWriter, r *http.Request) {
	if s.Vault == nil {
		writeError(w, http.StatusNotImplemented, "the vault isn't available on this hub")
		return
	}
	base, err := strconv.Atoi(r.Header.Get("If-Match"))
	if err != nil || base < 1 {
		writeError(w, http.StatusPreconditionRequired, "If-Match: the current revision of the vault")
		return
	}
	var req protocol.VaultRollbackRequest
	if !decode(w, r, &req) {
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
		writeError(w, http.StatusPreconditionFailed, "the vault changed on the hub: reload and try again")
		return
	}
	h, err := s.Vault.loadHistory()
	if err != nil {
		internalError(w, err)
		return
	}
	i := slices.IndexFunc(h.Revisions, func(f vaultFileJSON) bool { return f.Revision == req.Revision })
	if i < 0 {
		writeError(w, http.StatusNotFound, fmt.Sprintf("the hub doesn't keep revision %d", req.Revision))
		return
	}
	old := h.Revisions[i]
	// Like a save: never back to a key from before a key change.
	if have, then := keyGeneration(cur.Document), keyGeneration(old.Document); then < have {
		writeError(w, http.StatusConflict, fmt.Sprintf("revision %d is from before a key change (key generation %d, the vault is at %d): it can't be restored", old.Revision, then, have))
		return
	}
	by, _ := principal(r).Device()
	next := vaultFileJSON{Revision: cur.Revision + 1, Document: old.Document, RemovedKeys: removedKeys(cur, old.Document),
		SavedAt: s.Clock.Now().UTC(), SavedBy: by}
	if err := s.Vault.store(cur, next); err != nil {
		internalError(w, err)
		return
	}
	summary := fmt.Sprintf("vault rolled back to revision %d (now revision %d)", old.Revision, next.Revision)
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: principal(r).Actor, Action: "vault.rollback", Targets: []string{}, Summary: &summary})
	s.vaultSaved(r, cur.Document, next.Document, next.Revision)
	w.Header().Set("ETag", strconv.Itoa(next.Revision))
	writeJSON(w, http.StatusOK, map[string]int{"revision": next.Revision})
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
	actor := principal(r).Actor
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
