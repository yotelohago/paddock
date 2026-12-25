package agent

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// Hub addresses (SPEC §4.3). The hub tells its agents every address on which
// it presents its own pinned key (welcome, then hubAddresses when they
// change). The agent keeps them in its state directory, never in agent.json
// (which the installer writes), and when an attempt fails before reaching
// the hub (the name doesn't resolve, the connection is refused, times out,
// the network is unreachable, or the server's key isn't the pinned one) the
// next attempt, after the usual backoff, uses the next address, round-robin. The enrolled address always stays a
// candidate; the address that last connected is tried first.
//
// A server whose key doesn't match the pin is never accepted and never sees
// a request (the handshake fails first); it isn't the hub, so the agent moves
// on. What the hub itself says (401/403, a session that ends) stays a failure
// on that address. Every address gets exactly the same TLS check: the pinned
// key, hostname not checked (tlspin.ClientConfig).
//
// Only with a pinned key. With a certificate authority (--hub-ca FILE or
// system, or the system roots when no fingerprint is pinned) the hostname
// is what identifies the hub: an address from the list names a host the
// hub chose, not the person who enrolled the machine, and with public roots
// any host with a valid certificate for its own name would get the agent
// token. So in CA mode the agent keeps the list (and `paddock agent status`
// shows it) but connects only to its enrolled address.

const hubAddressesFile = "hub-addresses.json"

// HubAddressState is <stateDir>/hub-addresses.json (0600).
type HubAddressState struct {
	// HubID and Fingerprint: the hub and the pinned key the list came from.
	// A list is used only under the same pin (re-enrolled with another hub:
	// ignored and replaced).
	HubID       string                `json:"hubId,omitempty"`
	Fingerprint string                `json:"fingerprint,omitempty"`
	Addresses   []protocol.HubAddress `json:"addresses"`
	UpdatedAt   time.Time             `json:"updatedAt,omitzero"`
	// LastConnected: the address the agent last connected through (tried first).
	LastConnected   string    `json:"lastConnected,omitempty"`
	LastConnectedAt time.Time `json:"lastConnectedAt,omitzero"`
}

func hubAddressesPath(p Paths) string { return filepath.Join(p.StateDir, hubAddressesFile) }

// LoadHubAddresses reads the saved hub addresses (a zero state if none).
func LoadHubAddresses(p Paths) (HubAddressState, error) {
	var s HubAddressState
	b, err := os.ReadFile(hubAddressesPath(p))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// SaveHubAddresses writes them atomically, root-only like the other state files.
func SaveHubAddresses(p Paths, s HubAddressState) error {
	if s.Addresses == nil {
		s.Addresses = []protocol.HubAddress{}
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return writeFileAtomic(hubAddressesPath(p), b, 0o600)
}

// pinned is the config's pinned key fingerprint ("" in CA mode).
func pinned(cfg Config) string { return tlspin.Normalize(cfg.HubCertFingerprint) }

// FallbackAllowed: the agent falls back between addresses only with a
// pinned key (see the package comment above for CA mode).
func FallbackAllowed(cfg Config) bool { return pinned(cfg) != "" }

// usableFor reports whether the saved list belongs to this configuration:
// learned under the same pinned key, from the same hub.
func (s HubAddressState) usableFor(cfg Config, hubID string) bool {
	pin := pinned(cfg)
	return pin != "" && tlspin.Normalize(s.Fingerprint) == pin && (hubID == "" || s.HubID == "" || s.HubID == hubID)
}

// knows reports whether u is one of the listed addresses.
func (s HubAddressState) knows(u string) bool {
	k := addrKey(u)
	for _, a := range s.Addresses {
		if addrKey(a.URL) == k {
			return true
		}
	}
	return false
}

// addrKey compares addresses: scheme and host are case-insensitive, a
// trailing slash doesn't count.
func addrKey(u string) string { return strings.ToLower(strings.TrimRight(strings.TrimSpace(u), "/")) }

// cleanHubAddresses keeps what an agent may use: https://host[:port] (http://
// only to this machine, as agent.json), no path, each once, at most
// protocol.MaxHubAddresses. A kind it doesn't know is kept as lan.
func cleanHubAddresses(in []protocol.HubAddress) []protocol.HubAddress {
	out := []protocol.HubAddress{}
	seen := map[string]bool{}
	for _, a := range in {
		u := strings.TrimRight(strings.TrimSpace(a.URL), "/")
		p, err := url.Parse(u)
		if err != nil || CheckHubURL(u) != nil || (p.Path != "" && p.Path != "/") || seen[addrKey(u)] {
			continue
		}
		switch a.Kind {
		case protocol.HubAddressPublic, protocol.HubAddressTailnet, protocol.HubAddressLAN:
		default:
			a.Kind = protocol.HubAddressLAN
		}
		seen[addrKey(u)] = true
		out = append(out, protocol.HubAddress{URL: u, Kind: a.Kind})
		if len(out) == protocol.MaxHubAddresses {
			break
		}
	}
	return out
}

// HubCandidate is one address the agent may connect to.
type HubCandidate struct {
	URL      string `json:"url"`
	Kind     string `json:"kind,omitempty"`
	Enrolled bool   `json:"enrolled,omitempty"`
}

// hubCandidates: the enrolled address, then (with a pinned key) the hub's
// list in its order, https only: a pinned key can't be checked over http.
func hubCandidates(cfg Config, s HubAddressState, hubID string) []HubCandidate {
	enrolled := strings.TrimRight(cfg.HubURL, "/")
	out := []HubCandidate{{URL: enrolled, Enrolled: true}}
	if !FallbackAllowed(cfg) || !s.usableFor(cfg, hubID) {
		return out
	}
	for _, a := range cleanHubAddresses(s.Addresses) {
		if addrKey(a.URL) == addrKey(enrolled) {
			out[0].Kind = a.Kind
			continue
		}
		if !strings.HasPrefix(strings.ToLower(a.URL), "https://") {
			continue
		}
		out = append(out, HubCandidate{URL: a.URL, Kind: a.Kind})
	}
	return out
}

func indexOf(cs []HubCandidate, u string) int {
	k := addrKey(u)
	for i, c := range cs {
		if addrKey(c.URL) == k {
			return i
		}
	}
	return -1
}

// hubAddrs is the running agent's view: which address the next attempt
// uses, the list the hub sent, and the address that last connected.
type hubAddrs struct {
	paths Paths
	cfg   Config
	log   *slog.Logger

	mu     sync.Mutex
	state  HubAddressState
	hubID  string // the pinned hub id (trust.json)
	cands  []HubCandidate
	cur    int
	moving bool // moved on since the last connection (logged once)
}

func newHubAddrs(paths Paths, cfg Config, hubID string, log *slog.Logger) *hubAddrs {
	h := &hubAddrs{paths: paths, cfg: cfg, hubID: hubID, log: log}
	st, err := LoadHubAddresses(paths)
	if err != nil {
		log.Warn("hub addresses: ignoring the saved list", "err", err)
		st = HubAddressState{}
	}
	if !st.usableFor(cfg, hubID) {
		// Another hub's (or another key's) list: only the enrolled address.
		st.Addresses, st.LastConnected, st.LastConnectedAt = nil, "", time.Time{}
	}
	h.state = st
	h.cands = hubCandidates(cfg, st, hubID)
	if i := indexOf(h.cands, st.LastConnected); i >= 0 {
		h.cur = i
	}
	return h
}

// current is the address the next attempt uses.
func (h *hubAddrs) current() HubCandidate {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cands[h.cur]
}

func (h *hubAddrs) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.cands)
}

// unreachable: an attempt on u failed before reaching any hub. The next
// attempt uses the next address; the first move since the last connection
// is logged at INFO, later ones (every retry while the hub is away) at DEBUG.
func (h *hubAddrs) unreachable(u string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.cands) < 2 {
		return
	}
	i := indexOf(h.cands, u)
	if i < 0 {
		i = h.cur
	}
	h.cur = (i + 1) % len(h.cands)
	next := h.cands[h.cur]
	if !h.moving {
		h.moving = true
		h.log.Info("hub not reachable at this address; trying its other addresses", "address", u, "next", next.URL, "addresses", len(h.cands))
	} else {
		h.log.Debug("hub not reachable; next address", "address", u, "next", next.URL)
	}
}

// connected: the session on u got the hub's welcome. It is tried first
// from now on (saved when it changes).
func (h *hubAddrs) connected(u string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i := indexOf(h.cands, u); i >= 0 {
		h.cur = i
	}
	prev := h.state.LastConnected
	h.moving = false
	if addrKey(prev) == addrKey(u) {
		return
	}
	if prev != "" {
		h.log.Info("connected to the hub at another of its addresses", "address", u, "before", prev)
	}
	h.state.LastConnected, h.state.LastConnectedAt = u, time.Now().UTC()
	h.state.Fingerprint = pinned(h.cfg)
	if h.state.HubID == "" {
		h.state.HubID = h.hubID
	}
	h.saveLocked()
}

// learn takes the hub's list (welcome or hubAddresses), over the pinned
// connection of a hub whose id matches the pinned one.
func (h *hubAddrs) learn(list []protocol.HubAddress, hubID string) {
	clean := cleanHubAddresses(list)
	h.mu.Lock()
	defer h.mu.Unlock()
	fp := pinned(h.cfg)
	if protocol.SameHubAddresses(clean, h.state.Addresses) && h.state.Fingerprint == fp && (hubID == "" || h.state.HubID == hubID) {
		return
	}
	inUse := h.cands[h.cur].URL
	h.state.Addresses, h.state.Fingerprint, h.state.UpdatedAt = clean, fp, time.Now().UTC()
	if hubID != "" {
		h.state.HubID = hubID
	}
	h.cands = hubCandidates(h.cfg, h.state, h.hubID)
	h.cur = max(indexOf(h.cands, inUse), 0)
	h.saveLocked()
	if FallbackAllowed(h.cfg) {
		h.log.Info("the hub sent its addresses", "count", len(clean))
	} else {
		h.log.Info("the hub sent its addresses; not used: the hub is trusted by certificate authority, so only the enrolled address is", "count", len(clean))
	}
}

func (h *hubAddrs) saveLocked() {
	if err := SaveHubAddresses(h.paths, h.state); err != nil {
		h.log.Warn("save hub addresses", "err", err)
	}
}

// PreferredHubURL is the address to try first: the one that last connected,
// if it is still a candidate, else the enrolled one.
func PreferredHubURL(paths Paths, cfg Config) string {
	trust, _ := LoadTrust(paths)
	st, err := LoadHubAddresses(paths)
	cands := hubCandidates(cfg, st, trust.HubID)
	if err == nil && st.usableFor(cfg, trust.HubID) {
		if i := indexOf(cands, st.LastConnected); i >= 0 {
			return cands[i].URL
		}
	}
	return cands[0].URL
}

// HubAddressStatus is what `paddock agent status` shows about where the
// agent looks for its hub.
type HubAddressStatus struct {
	// InUse: the address the agent last connected through, tried first
	// (empty: it hasn't connected yet, so it starts with the enrolled one).
	InUse      string    `json:"inUse,omitempty"`
	InUseSince time.Time `json:"inUseSince,omitzero"`
	// Fallback: whether it moves on to the hub's other addresses.
	Fallback bool   `json:"fallback"`
	Note     string `json:"note,omitempty"`
	// Candidates in the order they are tried after the enrolled one.
	Candidates []HubCandidate `json:"candidates"`
	// FromHub: what the hub last sent (shown even when not used).
	FromHub []protocol.HubAddress `json:"fromHub,omitempty"`
}

// DescribeHubAddresses reads the saved state for `paddock agent status`.
func DescribeHubAddresses(paths Paths, cfg Config) HubAddressStatus {
	trust, _ := LoadTrust(paths)
	st, err := LoadHubAddresses(paths)
	out := HubAddressStatus{Fallback: FallbackAllowed(cfg)}
	if err != nil {
		out.Note = "the saved list can't be read: " + err.Error()
		st = HubAddressState{}
	}
	out.Candidates = hubCandidates(cfg, st, trust.HubID)
	switch {
	case !out.Fallback:
		out.Note = "the hub is trusted by certificate authority (its name is checked), so only the enrolled address is used"
	case len(st.Addresses) > 0 && !st.usableFor(cfg, trust.HubID):
		out.Note = "the saved list is from another hub or key and is not used"
	case len(st.Addresses) == 0 && err == nil:
		out.Note = "the hub hasn't sent its addresses yet (it may be older than this agent)"
	}
	if st.usableFor(cfg, trust.HubID) || !out.Fallback {
		out.FromHub = st.Addresses
	}
	if i := indexOf(out.Candidates, st.LastConnected); i >= 0 && (st.usableFor(cfg, trust.HubID) || i == 0) {
		out.InUse, out.InUseSince = out.Candidates[i].URL, st.LastConnectedAt
	}
	return out
}
