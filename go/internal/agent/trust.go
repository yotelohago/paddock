package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	// Groups of that set (SPEC §34.4): the machine groups its keys'
	// access refers to. Set with AdminKeys, from the same verified set.
	Groups []protocol.AccessGroup `json:"groups,omitzero"`
	// EnrolledAt: when this machine enrolled. Trust on first key (no keys
	// pinned at enrollment) is allowed only within TOFUWindow of it.
	EnrolledAt time.Time `json:"enrolledAt,omitzero"`
}

// TOFUWindow: how long after enrollment an agent that pinned no admin keys
// (the hub had none yet) takes the keys the hub announces. After that only
// `paddock agent trust reset` pins keys, so a hub compromised later can't
// hand an agent its own keys.
const TOFUWindow = time.Hour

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

// RoleUnverified marks a pinned key whose role this agent hasn't verified
// (SPEC §34.2): no role in the table, so it has no rights at all. Keys are
// pinned from the hub's unsigned list (enrollment, trust reset, trust on
// first key); their roles come only from a signed key set the agent
// verifies against them.
const RoleUnverified = "unverified"

// PinTrust is the trust pinned at enrollment, at `trust reset` and on trust
// on first key: the keys PinKeys selects from the hub's unsigned list, with
// roles only from a signed key set this agent can verify (SPEC §34.2):
//   - latest (the hub's newest signed set) is signed by a pinned key, is
//     for this hub, isn't older than prevVersion (the version this
//     machine had applied) and keeps the rules that need no previous set
//     (protocol.CheckAccess): it is trusted as a whole, keys, roles,
//     access and groups, as if it had arrived after enrollment;
//   - there is no signed set at all (latest nil and prevVersion 0: a hub
//     at version 0): the pinned keys are owners, as before roles;
//   - otherwise (a set exists that these keys can't verify, e.g. after
//     `paddock hub admins reset`): every pinned key is RoleUnverified, with
//     no rights, until the next signed set (see applyKeySet).
//
// The unsigned roles the hub sends are never used: a compromised hub could
// otherwise make a pinned viewer an owner by sending role "".
func PinTrust(hubID string, offered []protocol.AdminKey, fingerprints []string, latest *protocol.Signed, prevVersion int) (Trust, error) {
	pinned, err := PinKeys(offered, fingerprints)
	if err != nil {
		return Trust{}, err
	}
	keys := make([]protocol.AdminKey, len(pinned))
	for i, k := range pinned {
		keys[i] = protocol.AdminKey{KeyID: k.KeyID, PublicKey: k.PublicKey, DeviceName: k.DeviceName}
	}
	t := Trust{HubID: hubID, KeySetVersion: prevVersion}
	if latest == nil && prevVersion == 0 {
		t.AdminKeys = keys // no signed set yet: owners (absent role)
		return t, nil
	}
	if latest != nil {
		if kr, err := signing.NewKeyring(keys); err == nil {
			if p, err := kr.VerifyKeySet(*latest); err == nil && p.HubID == hubID && p.Version >= prevVersion &&
				protocol.CheckAccess(p.Keys, p.Groups) == nil {
				// Signed by a pinned key: trust it as a whole, exactly as
				// if it had arrived after enrollment (applyKeySet).
				t.AdminKeys, t.KeySetVersion, t.KeySet, t.Groups = p.Keys, p.Version, latest, p.Groups
				return t, nil
			}
		}
	}
	for i := range keys {
		keys[i].Role = RoleUnverified
	}
	t.AdminKeys = keys
	return t, nil
}

// rolesUnverified: the pinned keys' roles wait for a signed set (PinTrust).
func RolesUnverified(keys []protocol.AdminKey) bool {
	for _, k := range keys {
		if k.Role == RoleUnverified {
			return true
		}
	}
	return false
}

// replayCache remembers executed command ids until their batch expires.
//
// Expiry is judged against the newest issuedAt of any command this machine
// accepted (latest, persisted, only ever moving forward), not against the
// machine's clock: if the clock is set back, entries pruned under the later
// time would otherwise be forgotten while their batches look valid again.
// A batch that expired (with skew) before latest is refused as stale, and
// only such entries are pruned, so a pruned id can never run twice.
type replayCache struct {
	mu     sync.Mutex
	path   string
	seen   map[string]time.Time // commandId -> expiresAt
	latest time.Time            // newest accepted issuedAt (signed)
}

type replayFile struct {
	Seen   map[string]time.Time `json:"seen"`
	Latest time.Time            `json:"latest"`
}

func openReplayCache(p Paths) *replayCache {
	r := &replayCache{path: filepath.Join(p.StateDir, "replay.json"), seen: map[string]time.Time{}}
	b, err := os.ReadFile(r.path)
	if err != nil {
		return r
	}
	var f replayFile
	if json.Unmarshal(b, &f) == nil && f.Seen != nil {
		r.seen, r.latest = f.Seen, f.Latest
		return r
	}
	json.Unmarshal(b, &r.seen) // the format before latest: {commandId: expiresAt}
	if r.seen == nil {
		r.seen = map[string]time.Time{}
	}
	for _, exp := range r.seen { // no command in it can be older than this
		if t := exp.Add(-signing.MaxLifetime); t.After(r.latest) {
			r.latest = t
		}
	}
	return r
}

// errStale: the batch expired before a newer command this machine accepted.
var errStale = errors.New("stale")

// claim records id; false if it was already used. Persisted before execution.
func (r *replayCache) claim(id string, issued, expires time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if expires.Add(signing.ClockSkew).Before(r.latest) {
		return false, errStale
	}
	if _, dup := r.seen[id]; dup {
		return false, nil
	}
	if issued.After(r.latest) {
		r.latest = issued
	}
	for k, exp := range r.seen {
		if exp.Add(signing.ClockSkew).Before(r.latest) {
			delete(r.seen, k)
		}
	}
	r.seen[id] = expires
	b, _ := json.Marshal(replayFile{Seen: r.seen, Latest: r.latest})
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
	// Roles and access (SPEC §34.2, §34.4): a key without access needs a
	// role whose classes include the command's (keys without a role are
	// owners, so sets from before roles behave as they always did); a key
	// with access needs a grant of the kind's permission that covers this
	// machine's own agent id.
	if err := checkSigner(trust, c.Batch.KeyID, p.Kind, p.Args, a.Creds.AgentID); err != nil {
		return verified{}, err
	}
	ok, err := a.replay.claim(c.CommandID, p.IssuedAt, p.ExpiresAt)
	if errors.Is(err, errStale) {
		return verified{}, reject(protocol.RejectExpired, "command %s expired before a newer command this machine already ran (is the clock right?)", c.CommandID)
	}
	if err != nil {
		return verified{}, reject(protocol.RejectMalformed, "replay cache: %v", err)
	}
	if !ok {
		return verified{}, reject(protocol.RejectReplay, "command %s was already received", c.CommandID)
	}
	return verified{CommandID: c.CommandID, Batch: p, KeyID: c.Batch.KeyID}, nil
}

// checkSigner: the signer may run kind (with args) on this machine, by its
// role or its access in the key set this machine trusts (a rejection with
// reason role or access otherwise).
func checkSigner(trust Trust, keyID, kind string, args json.RawMessage, agentID string) error {
	k, found := protocol.AccessOf(trust.AdminKeys, trust.Groups, keyID)
	if !found { // the signature was checked against these keys: can't happen
		return reject(protocol.RejectUnknownKey, "key %s is not trusted by this machine", short(keyID))
	}
	ok, why := k.AllowsCommand(kind, args, agentID)
	switch {
	case ok:
		return nil
	case why == protocol.RejectAccess:
		return reject(protocol.RejectAccess, "key %s has no grant of %s on this machine (%s)", short(keyID), protocol.CommandPermission(kind, args), kind)
	default:
		role := protocol.EffectiveRole(k.Role)
		return reject(protocol.RejectRole, "key %s has role %s, which can't run %s commands (%s)", short(keyID), role, protocol.CommandClass(kind, args), kind)
	}
}

// verifyCancel checks a signed cancel the same way. It returns the trust it
// was checked against: the caller checks the signer may run the cancelled
// command (checkSigner).
func (a *Agent) verifyCancel(c protocol.Cancel, now time.Time) (Trust, error) {
	a.mu.Lock()
	trust := a.trust
	a.mu.Unlock()
	kr, err := signing.NewKeyring(trust.AdminKeys)
	if err != nil {
		return Trust{}, err
	}
	p, err := kr.VerifyCancel(c.Cancel)
	if err != nil {
		return Trust{}, err
	}
	if p.HubID != trust.HubID || p.CommandID != c.CommandID {
		return Trust{}, errors.New("cancel is for another hub or command")
	}
	if r := signing.CheckWindow(p.IssuedAt, p.ExpiresAt, now); r != "" {
		return Trust{}, errors.New("cancel " + r)
	}
	return trust, nil
}

// tofuOpen: trust on first key is still allowed (within TOFUWindow of
// enrollment; never for a trust file without an enrollment time).
func (a *Agent) tofuOpen(now time.Time) bool {
	t := a.trust.EnrolledAt
	return !t.IsZero() && !now.Before(t.Add(-signing.ClockSkew)) && now.Before(t.Add(TOFUWindow))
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
	if len(a.trust.AdminKeys) == 0 && len(w.AdminKeys) > 0 && !a.tofuOpen(time.Now()) {
		a.Log.Error("no admin keys are pinned and enrollment was too long ago to trust the hub's keys on first use: run `paddock agent trust reset --admin-keys KEYID` as root",
			"enrolledAt", a.trust.EnrolledAt, "window", TOFUWindow)
	} else if len(a.trust.AdminKeys) == 0 && len(w.AdminKeys) > 0 {
		// Roles only from a signed set these keys verify (PinTrust).
		if t, err := PinTrust(a.trust.HubID, w.AdminKeys, nil, w.KeySet, a.trust.KeySetVersion); err != nil {
			a.Log.Error("hub announced invalid admin keys", "err", err)
		} else {
			a.trust.AdminKeys, a.trust.KeySetVersion, a.trust.KeySet, a.trust.Groups, changed = t.AdminKeys, t.KeySetVersion, t.KeySet, t.Groups, true
			a.Log.Warn("no admin keys were pinned at enrollment; trusting the hub's current keys (trust on first key)", "keys", keyIDs(t.AdminKeys),
				"rolesVerified", !RolesUnverified(t.AdminKeys))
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
	// Roles and access (SPEC §34.2, §34.4): only a key that may manage
	// access signs a set, except one that only removes its own key (and
	// leaves everyone's access and the groups alone); an owner always
	// remains; every role is a preset its key's access contains.
	// While the pinned keys' roles are unverified (PinTrust: pinned after a
	// hub reset, say), the first set one of them signs sets the roles: the
	// keys were chosen locally (--admin-keys, trust reset) or on first use.
	current := a.trust.AdminKeys
	if RolesUnverified(current) {
		current = slices.Clone(current)
		for i := range current {
			current[i].Role = ""
		}
	}
	if err := protocol.CheckKeySet(protocol.KeySetPayload{Keys: current, Groups: a.trust.Groups}, p, s.KeyID); err != nil {
		a.Log.Error("rejected admin key set", "err", err, "signedBy", s.KeyID, "version", p.Version)
		return false
	}
	before := keyIDs(a.trust.AdminKeys)
	a.trust.AdminKeys, a.trust.KeySetVersion, a.trust.KeySet, a.trust.Groups = p.Keys, p.Version, &s, p.Groups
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
