package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// Trust is what the agent pins (SPEC §4.2, §10): the hub it belongs to and the
// admin keys allowed to run commands. Stored root-only next to the credentials.
// Unsigned messages can never change it, except trust-on-first-key when empty.
type Trust struct {
	HubID     string              `json:"hubId"`
	AdminKeys []protocol.AdminKey `json:"adminKeys"`
	// KeySetVersion is the version of the last signed admin key set applied
	// (0: only the keys pinned at enrollment). KeySet is that signed statement.
	KeySetVersion int              `json:"keySetVersion,omitempty"`
	KeySet        *protocol.Signed `json:"keySet,omitempty"`
}

func trustPath(p Paths) string { return filepath.Join(p.StateDir, "trust.json") }

func LoadTrust(p Paths) (Trust, error) {
	var t Trust
	b, err := os.ReadFile(trustPath(p))
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	return t, json.Unmarshal(b, &t)
}

func SaveTrust(p Paths, t Trust) error {
	b, _ := json.MarshalIndent(t, "", "  ")
	return writeFileAtomic(trustPath(p), b, 0o600)
}

// PinKeys selects the keys to trust at enrollment. With fingerprints given
// (--admin-keys), every fingerprint must be offered by the hub and only those
// are pinned. Without them, all offered keys are pinned (trust on first use).
func PinKeys(offered []protocol.AdminKey, fingerprints []string) ([]protocol.AdminKey, error) {
	if _, err := signing.NewKeyring(offered); err != nil {
		return nil, fmt.Errorf("hub offered an invalid admin key: %w", err)
	}
	if len(fingerprints) == 0 {
		return offered, nil
	}
	byID := map[string]protocol.AdminKey{}
	for _, k := range offered {
		byID[k.KeyID] = k
	}
	var out []protocol.AdminKey
	for _, f := range fingerprints {
		f = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(f), " ", ""))
		k, ok := byID[f]
		if !ok {
			return nil, fmt.Errorf("admin key %s was not offered by the hub: refusing to enroll (wrong hub?)", f)
		}
		out = append(out, k)
	}
	return out, nil
}

// replayCache remembers executed command ids until their batch expires.
type replayCache struct {
	mu   sync.Mutex
	path string
	seen map[string]time.Time // commandId -> expiresAt
}

func openReplayCache(p Paths) *replayCache {
	r := &replayCache{path: filepath.Join(p.StateDir, "replay.json"), seen: map[string]time.Time{}}
	if b, err := os.ReadFile(r.path); err == nil {
		json.Unmarshal(b, &r.seen)
	}
	return r
}

// claim records id; false if it was already used. Persisted before execution.
func (r *replayCache) claim(id string, expires, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, exp := range r.seen {
		if now.After(exp.Add(signing.ClockSkew)) {
			delete(r.seen, k)
		}
	}
	if _, dup := r.seen[id]; dup {
		return false, nil
	}
	r.seen[id] = expires
	b, _ := json.Marshal(r.seen)
	return true, writeFileAtomic(r.path, b, 0o600)
}

// verified is a command that passed every check and may run.
type verified struct {
	CommandID string
	Batch     protocol.BatchPayload
	KeyID     string
}

// rejection carries a protocol reject reason.
type rejection struct {
	reason, detail string
}

func (r *rejection) Error() string { return r.reason + ": " + r.detail }

func reject(reason, detail string, a ...any) error {
	return &rejection{reason, fmt.Sprintf(detail, a...)}
}

// verifyCommand applies SPEC §10 before anything runs: trusted key, valid
// signature, this hub, this machine and command id, time window, no replay.
func (a *Agent) verifyCommand(c protocol.Command, now time.Time) (verified, error) {
	a.mu.Lock()
	trust := a.trust
	a.mu.Unlock()
	kr, err := signing.NewKeyring(trust.AdminKeys)
	if err != nil {
		return verified{}, reject(protocol.RejectMalformed, "pinned keys: %v", err)
	}
	p, err := kr.VerifyBatch(c.Batch)
	switch {
	case errors.Is(err, signing.ErrUnknownKey):
		ids := make([]string, 0, len(kr))
		for id := range kr {
			ids = append(ids, id[:8])
		}
		sort.Strings(ids)
		return verified{}, reject(protocol.RejectUnknownKey, "key %s is not trusted by this machine (trusted: %s)", c.Batch.KeyID, strings.Join(ids, ", "))
	case errors.Is(err, signing.ErrBadSignature):
		return verified{}, reject(protocol.RejectBadSignature, "signature does not verify for key %s", c.Batch.KeyID)
	case err != nil:
		return verified{}, reject(protocol.RejectMalformed, "%v", err)
	}
	if trust.HubID == "" || p.HubID != trust.HubID {
		return verified{}, reject(protocol.RejectWrongHub, "batch is for %s, this machine belongs to %s", p.HubID, trust.HubID)
	}
	targeted := false
	for _, t := range p.Targets {
		if t.MachineID == a.Creds.AgentID && t.CommandID == c.CommandID {
			targeted = true
		}
	}
	if !targeted {
		return verified{}, reject(protocol.RejectNotTargeted, "command %s is not addressed to this machine", c.CommandID)
	}
	if r := signing.CheckWindow(p.IssuedAt, p.ExpiresAt, now); r != "" {
		return verified{}, reject(r, "valid %s – %s, agent time %s", p.IssuedAt.Format(time.RFC3339), p.ExpiresAt.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	// Roles (SPEC §34.2): the signer's role in the key set this machine
	// trusts must allow the command's class. Keys without a role are owners,
	// so sets from before roles behave as they always did.
	role, _ := protocol.KeyRole(trust.AdminKeys, c.Batch.KeyID)
	if class := protocol.CommandClass(p.Kind, p.Args); !protocol.RightsOf(role).AllowsCommand(class) {
		return verified{}, reject(protocol.RejectRole, "key %s has role %s, which can't run %s commands (%s)", short(c.Batch.KeyID), role, class, p.Kind)
	}
	ok, err := a.replay.claim(c.CommandID, p.ExpiresAt, now)
	if err != nil {
		return verified{}, reject(protocol.RejectMalformed, "replay cache: %v", err)
	}
	if !ok {
		return verified{}, reject(protocol.RejectReplay, "command %s was already received", c.CommandID)
	}
	return verified{CommandID: c.CommandID, Batch: p, KeyID: c.Batch.KeyID}, nil
}

// verifyCancel checks a signed cancel the same way. It returns the signer's
// role: the caller checks it may run the cancelled command's class.
func (a *Agent) verifyCancel(c protocol.Cancel, now time.Time) (string, error) {
	a.mu.Lock()
	trust := a.trust
	a.mu.Unlock()
	kr, err := signing.NewKeyring(trust.AdminKeys)
	if err != nil {
		return "", err
	}
	p, err := kr.VerifyCancel(c.Cancel)
	if err != nil {
		return "", err
	}
	if p.HubID != trust.HubID || p.CommandID != c.CommandID {
		return "", errors.New("cancel is for another hub or command")
	}
	if r := signing.CheckWindow(p.IssuedAt, p.ExpiresAt, now); r != "" {
		return "", errors.New("cancel " + r)
	}
	role, _ := protocol.KeyRole(trust.AdminKeys, c.Cancel.KeyID)
	return role, nil
}

// applyWelcomeTrust pins the hub id and, only when nothing is pinned yet, the
// announced admin keys (trust on first key, logged loudly).
func (a *Agent) applyWelcomeTrust(w protocol.Welcome) {
	a.mu.Lock()
	defer a.mu.Unlock()
	changed := false
	if a.trust.HubID == "" && w.HubID != "" {
		a.trust.HubID, changed = w.HubID, true
	} else if w.HubID != "" && w.HubID != a.trust.HubID {
		a.Log.Error("hub id changed: commands from this hub will be rejected (re-enroll if this is intended)", "pinned", a.trust.HubID, "hub", w.HubID)
	}
	if len(a.trust.AdminKeys) == 0 && len(w.AdminKeys) > 0 {
		if _, err := signing.NewKeyring(w.AdminKeys); err != nil {
			a.Log.Error("hub announced invalid admin keys", "err", err)
		} else {
			a.trust.AdminKeys, changed = w.AdminKeys, true
			ids := make([]string, len(w.AdminKeys))
			for i, k := range w.AdminKeys {
				ids[i] = k.KeyID
			}
			a.Log.Warn("no admin keys were pinned at enrollment; trusting the hub's current keys (trust on first key)", "keys", ids)
		}
	}
	if changed {
		if err := SaveTrust(a.Paths, a.trust); err != nil {
			a.Log.Error("save trust", "err", err)
		}
	}
}

// applyKeySet replaces the trusted admin keys with a signed key set (SPEC §10)
// only if it is signed by a key trusted now, is for this hub, and is newer
// than the one applied before. The hub relays it but can't forge or replay one.
func (a *Agent) applyKeySet(s protocol.Signed) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	// The hub resends its latest key set on every connect. One we already have
	// (or an older one) is skipped before verifying: after a local trust reset
	// its signer may no longer be trusted, and that's not worth an error.
	if v, ok := keySetVersion(s); ok && v <= a.trust.KeySetVersion {
		return false
	}
	kr, err := signing.NewKeyring(a.trust.AdminKeys)
	if err != nil || len(kr) == 0 {
		a.Log.Warn("ignoring admin key set: no trusted admin keys to check it with")
		return false
	}
	p, err := kr.VerifyKeySet(s)
	if err != nil {
		a.Log.Error("rejected admin key set", "err", err, "signedBy", s.KeyID)
		return false
	}
	if a.trust.HubID != "" && p.HubID != a.trust.HubID {
		a.Log.Error("rejected admin key set for another hub", "hub", p.HubID, "pinned", a.trust.HubID)
		return false
	}
	if p.Version <= a.trust.KeySetVersion {
		return false // already applied (sent again on every connect) or an old one replayed
	}
	// Roles (SPEC §34.2): only a key that may manage access signs a set,
	// except one that only removes its own key; an owner always remains.
	if err := protocol.CheckKeySetRoles(a.trust.AdminKeys, p.Keys, s.KeyID); err != nil {
		a.Log.Error("rejected admin key set", "err", err, "signedBy", s.KeyID, "version", p.Version)
		return false
	}
	before := keyIDs(a.trust.AdminKeys)
	a.trust.AdminKeys, a.trust.KeySetVersion, a.trust.KeySet = p.Keys, p.Version, &s
	if err := SaveTrust(a.Paths, a.trust); err != nil {
		a.Log.Error("save trust", "err", err)
	}
	a.Log.Info("admin keys updated", "version", p.Version, "signedBy", s.KeyID, "before", before, "now", keyIDs(p.Keys))
	return true
}

// keySetVersion reads the version from an unverified key set (only used to
// skip old ones; anything newer is fully verified).
func keySetVersion(s protocol.Signed) (int, bool) {
	raw, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return 0, false
	}
	var p struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return 0, false
	}
	return p.Version, true
}

func short(id string) string { return id[:min(8, len(id))] }

func keyIDs(ks []protocol.AdminKey) []string {
	out := make([]string, len(ks))
	for i, k := range ks {
		out[i] = k.KeyID
	}
	return out
}
