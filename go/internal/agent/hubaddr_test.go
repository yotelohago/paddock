package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// Hub addresses (SPEC §4.3) on the agent: what it keeps, the order it tries,
// and which failures move it on to the next address.

const testToken = "at_testtesttest.secretsecretsecret"

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestHubAddressStateRoundTrip(t *testing.T) {
	p := Paths{StateDir: filepath.Join(t.TempDir(), "state")}
	if s, err := LoadHubAddresses(p); err != nil || len(s.Addresses) != 0 || s.LastConnected != "" {
		t.Fatalf("missing file: %+v %v", s, err)
	}
	in := HubAddressState{HubID: "hub_1", Fingerprint: "ab12", UpdatedAt: time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC),
		Addresses:     []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}, {URL: "https://mini-01.local:8080", Kind: "lan"}},
		LastConnected: "https://100.100.0.10:8080", LastConnectedAt: time.Date(2026, 12, 7, 22, 1, 0, 0, time.UTC)}
	if err := SaveHubAddresses(p, in); err != nil {
		t.Fatal(err)
	}
	out, err := LoadHubAddresses(p)
	if err != nil || out.HubID != in.HubID || out.Fingerprint != in.Fingerprint || !protocol.SameHubAddresses(out.Addresses, in.Addresses) ||
		out.LastConnected != in.LastConnected || !out.LastConnectedAt.Equal(in.LastConnectedAt) || !out.UpdatedAt.Equal(in.UpdatedAt) {
		t.Fatalf("round trip: %+v %v", out, err)
	}
	if runtime.GOOS != "windows" { // Windows: the state directory's ACL protects it
		fi, err := os.Stat(hubAddressesPath(p))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v %v", fi.Mode(), err)
		}
	}
	entries, _ := os.ReadDir(p.StateDir)
	if len(entries) != 1 {
		t.Fatalf("left temporary files: %v", entries)
	}
	// An empty list is written as [], not null.
	SaveHubAddresses(p, HubAddressState{})
	b, _ := os.ReadFile(hubAddressesPath(p))
	if !strings.Contains(string(b), `"addresses": []`) {
		t.Fatalf("empty list: %s", b)
	}
}

func TestCleanHubAddresses(t *testing.T) {
	var in []protocol.HubAddress
	for _, u := range []string{
		"https://hub.example.com/", // trailing slash dropped
		"https://HUB.example.com",  // the same address
		"http://hub.example.com",   // plain http, not this machine
		"http://127.0.0.1:8080",    // this machine: allowed (as in agent.json)
		"https://hub.example.com/paddock",
		"https://alex@hub.example.com",
		"ftp://hub.example.com",
		"not a url",
	} {
		in = append(in, protocol.HubAddress{URL: u, Kind: protocol.HubAddressPublic})
	}
	in = append(in, protocol.HubAddress{URL: "https://mini-01.local:8080", Kind: "satellite"}) // unknown kind: lan
	for i := range 10 {
		in = append(in, protocol.HubAddress{URL: "https://192.0.2." + string(rune('1'+i)) + ":8080", Kind: "lan"})
	}
	got := cleanHubAddresses(in)
	if len(got) != protocol.MaxHubAddresses || got[0].URL != "https://hub.example.com" || got[1].URL != "http://127.0.0.1:8080" ||
		got[2] != (protocol.HubAddress{URL: "https://mini-01.local:8080", Kind: protocol.HubAddressLAN}) {
		t.Fatalf("cleaned: %+v", got)
	}
}

func TestCandidatesOnlyWithAPinnedKey(t *testing.T) {
	list := []protocol.HubAddress{{URL: "https://hub.example.com", Kind: "public"}, {URL: "https://100.100.0.10:8080", Kind: "tailnet"},
		{URL: "https://mini-01.local:8080", Kind: "lan"}, {URL: "http://127.0.0.1:8080", Kind: "lan"}}
	st := HubAddressState{HubID: "hub_1", Fingerprint: "AB:12", Addresses: list}
	cfg := DefaultConfig()
	cfg.HubURL, cfg.HubCertFingerprint = "https://mini-01.local:8080/", "ab12"
	got := hubCandidates(cfg, st, "hub_1")
	want := []HubCandidate{{URL: "https://mini-01.local:8080", Kind: "lan", Enrolled: true},
		{URL: "https://hub.example.com", Kind: "public"}, {URL: "https://100.100.0.10:8080", Kind: "tailnet"}} // never http: the pin can't be checked
	if len(got) != len(want) {
		t.Fatalf("candidates %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidate %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	// A certificate authority (or the system roots): the enrolled address only.
	for _, ca := range []string{"system", "", "/var/lib/paddock/hub-ca.pem"} {
		c := cfg
		c.HubCertFingerprint, c.HubCA = "", ca
		if got := hubCandidates(c, HubAddressState{HubID: "hub_1", Addresses: list}, "hub_1"); len(got) != 1 || !got[0].Enrolled {
			t.Fatalf("CA mode %q: %+v", ca, got)
		}
	}
	// A list learned under another key, or from another hub: not used.
	c := cfg
	c.HubCertFingerprint = "cd34"
	if got := hubCandidates(c, st, "hub_1"); len(got) != 1 {
		t.Fatalf("other key: %+v", got)
	}
	if got := hubCandidates(cfg, st, "hub_2"); len(got) != 1 {
		t.Fatalf("other hub: %+v", got)
	}
}

func TestAddressOrderAndLastGood(t *testing.T) {
	p := Paths{StateDir: t.TempDir()}
	cfg := DefaultConfig()
	cfg.HubURL, cfg.HubCertFingerprint = "https://mini-01.local:8080", "ab12"
	h := newHubAddrs(p, cfg, "hub_1", quietLog())
	if h.count() != 1 || h.current().URL != cfg.HubURL {
		t.Fatalf("no list yet: %+v", h.cands)
	}
	h.unreachable(cfg.HubURL) // one address: nothing to move to
	if h.current().URL != cfg.HubURL {
		t.Fatal("moved with one address")
	}
	h.learn([]protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}, {URL: "https://192.0.2.10:8080", Kind: "lan"}}, "hub_1")
	if h.count() != 3 || h.current().URL != cfg.HubURL {
		t.Fatalf("learned: %+v cur %d", h.cands, h.cur)
	}
	// Round-robin.
	for _, want := range []string{"https://100.100.0.10:8080", "https://192.0.2.10:8080", cfg.HubURL, "https://100.100.0.10:8080"} {
		h.unreachable(h.current().URL)
		if got := h.current().URL; got != want {
			t.Fatalf("next %s, want %s", got, want)
		}
	}
	h.connected("https://100.100.0.10:8080")
	// A restart starts with the address that connected.
	h2 := newHubAddrs(p, cfg, "hub_1", quietLog())
	if h2.current().URL != "https://100.100.0.10:8080" || h2.count() != 3 {
		t.Fatalf("after restart: %+v cur %d", h2.cands, h2.cur)
	}
	// The list changes while connected: the address in use stays current.
	h2.learn([]protocol.HubAddress{{URL: "https://hub.example.com", Kind: "public"}, {URL: "https://100.100.0.10:8080", Kind: "tailnet"}}, "hub_1")
	if h2.current().URL != "https://100.100.0.10:8080" || h2.count() != 3 {
		t.Fatalf("after a change: %+v cur %d", h2.cands, h2.cur)
	}
	// Re-enrolled with another hub key: the old list and last address are dropped.
	other := cfg
	other.HubCertFingerprint = "cd34"
	if h3 := newHubAddrs(p, other, "hub_1", quietLog()); h3.count() != 1 || h3.current().URL != cfg.HubURL {
		t.Fatalf("another key: %+v", h3.cands)
	}
	if PreferredHubURL(p, cfg) != "https://100.100.0.10:8080" || PreferredHubURL(p, other) != cfg.HubURL {
		t.Fatal("preferred address")
	}
}

// fakeHub is a TLS server with its own key speaking just enough of the agent
// protocol: hello, welcome (with addresses), then reading until closed.
type fakeHub struct {
	srv      *httptest.Server
	fp       string
	status   int // answer the upgrade with this status instead (e.g. 401)
	welcome  []protocol.HubAddress
	later    []protocol.HubAddress // sent as hubAddresses after welcome (nil: nothing)
	hellos   chan string           // the address the agent dialed (Host header)
	requests int
	mu       sync.Mutex
}

func newFakeHub(t *testing.T) *fakeHub {
	t.Helper()
	cert, fp, err := tlspin.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHub{fp: fp, hellos: make(chan string, 16)}
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	h.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	return h
}

func (h *fakeHub) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.requests++
	status := h.status
	h.mu.Unlock()
	if status != 0 || r.Header.Get("Authorization") != "Bearer "+testToken {
		http.Error(w, "unauthorized", max(status, http.StatusUnauthorized))
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	ctx := r.Context()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		var env protocol.Envelope
		if json.Unmarshal(b, &env) != nil || env.Type != protocol.TypeHello {
			continue
		}
		write := func(typ string, p any) {
			e, _ := protocol.NewEnvelope(typ, time.Now(), p)
			b, _ := json.Marshal(e)
			c.Write(ctx, websocket.MessageText, b)
		}
		write(protocol.TypeWelcome, protocol.Welcome{ServerTime: time.Now(), HubID: "hub_1", AdminKeys: []protocol.AdminKey{}, HubAddresses: h.welcome})
		if h.later != nil {
			write(protocol.TypeHubAddresses, protocol.HubAddresses{Addresses: h.later})
		}
		h.hellos <- r.Host
	}
}

func (h *fakeHub) requestCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.requests
}

// fakeNet maps the addresses the agent dials: to a server, to a refused
// connection, or (not listed) to a name that doesn't resolve.
type fakeNet struct {
	mu     sync.Mutex
	routes map[string]string
	dialed []string
}

func (n *fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, addr)
	route := n.routes[addr]
	n.mu.Unlock()
	host, _, _ := net.SplitHostPort(addr)
	switch route {
	case "":
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
	case "refused":
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	case "unreachable":
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, route)
}

func (n *fakeNet) attempts() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialed...)
}

// testAddrAgent is an enrolled agent pinning pin, with enrolled as its hub
// URL and list saved as what the hub announced before.
func testAddrAgent(t *testing.T, dir, enrolled, pin string, list []protocol.HubAddress, n *fakeNet) *Agent {
	t.Helper()
	paths := DefaultPaths(dir)
	cfg := DefaultConfig()
	cfg.HubURL, cfg.HubCertFingerprint = enrolled, pin
	if err := SaveCredentials(paths, Credentials{AgentID: "m1", AgentToken: testToken}); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrust(paths, Trust{HubID: "hub_1"}); err != nil {
		t.Fatal(err)
	}
	if list != nil {
		if st, _ := LoadHubAddresses(paths); st.Fingerprint == "" {
			SaveHubAddresses(paths, HubAddressState{HubID: "hub_1", Fingerprint: pin, Addresses: list})
		}
	}
	a, err := New(cfg, paths, stubPlatform{}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Buffer.Close() })
	a.collectors, a.containers = nil, nil // no Docker or Podman on this machine
	a.dial, a.retryBase = n.dial, 5*time.Millisecond
	return a
}

func runFor(t *testing.T, a *Agent, until func() bool, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.connectLoop(ctx); close(done) }()
	deadline := time.Now().Add(d)
	for !until() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

// The enrolled .local name no longer resolves: the next attempt uses the
// hub's tailnet address, which connects and is remembered.
func TestDNSFailureMovesToTheNextAddress(t *testing.T) {
	hub := newFakeHub(t)
	n := &fakeNet{routes: map[string]string{"100.100.0.10:8080": hub.srv.Listener.Addr().String()}}
	hub.welcome = []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}, {URL: "https://mini-01.local:8080", Kind: "lan"}}
	list := []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}}
	dir := t.TempDir()
	a := testAddrAgent(t, dir, "https://mini-01.local:8080", hub.fp, list, n)
	connected := false
	runFor(t, a, func() bool {
		select {
		case <-hub.hellos:
			connected = true
		default:
		}
		return connected
	}, 10*time.Second)
	if !connected {
		t.Fatalf("never connected; dialed %v", n.attempts())
	}
	if got := n.attempts(); len(got) < 2 || got[0] != "mini-01.local:8080" || got[1] != "100.100.0.10:8080" {
		t.Fatalf("dialed %v", got)
	}
	st, _ := LoadHubAddresses(a.Paths)
	if st.LastConnected != "https://100.100.0.10:8080" || !protocol.SameHubAddresses(st.Addresses, hub.welcome) || st.HubID != "hub_1" {
		t.Fatalf("state %+v", st)
	}
	// Next start: the address that connected first.
	n2 := &fakeNet{routes: n.routes}
	a2 := testAddrAgent(t, dir, "https://mini-01.local:8080", hub.fp, nil, n2)
	again := false
	runFor(t, a2, func() bool {
		select {
		case <-hub.hellos:
			again = true
		default:
		}
		return again
	}, 10*time.Second)
	if got := n2.attempts(); !again || got[0] != "100.100.0.10:8080" {
		t.Fatalf("after restart: connected %v, dialed %v", again, got)
	}
}

// Refused and unreachable are "no hub there" too.
func TestRefusedAndUnreachableMoveOn(t *testing.T) {
	hub := newFakeHub(t)
	n := &fakeNet{routes: map[string]string{"192.0.2.10:8080": "refused", "198.51.100.7:8080": "unreachable", "100.100.0.10:8080": hub.srv.Listener.Addr().String()}}
	list := []protocol.HubAddress{{URL: "https://198.51.100.7:8080", Kind: "lan"}, {URL: "https://100.100.0.10:8080", Kind: "tailnet"}}
	a := testAddrAgent(t, t.TempDir(), "https://192.0.2.10:8080", hub.fp, list, n)
	got := ""
	runFor(t, a, func() bool {
		select {
		case got = <-hub.hellos:
		default:
		}
		return got != ""
	}, 10*time.Second)
	if want := []string{"192.0.2.10:8080", "198.51.100.7:8080", "100.100.0.10:8080"}; strings.Join(n.attempts()[:3], " ") != strings.Join(want, " ") {
		t.Fatalf("dialed %v", n.attempts())
	}
}

// A server with another key at the enrolled address (a reused DHCP address,
// another hub on the old name) is never accepted and never sees a request, so
// never the token: the handshake fails on the pin first. It isn't the hub,
// though, so the agent moves on to the hub's next address, where the same pin
// check applies, instead of staying stranded there.
func TestPinMismatchMovesOnButIsNeverAccepted(t *testing.T) {
	hub, impostor := newFakeHub(t), newFakeHub(t)
	n := &fakeNet{routes: map[string]string{"mini-01.local:8080": impostor.srv.Listener.Addr().String(),
		"100.100.0.10:8080": hub.srv.Listener.Addr().String()}}
	list := []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}}
	a := testAddrAgent(t, t.TempDir(), "https://mini-01.local:8080", hub.fp, list, n)
	reached, err := a.runSession(context.Background(), a.addrs.current().URL)
	if reached || !errors.Is(err, tlspin.ErrPinMismatch) || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("first attempt: reached %v err %v", reached, err)
	}
	got := ""
	runFor(t, a, func() bool {
		select {
		case got = <-hub.hellos:
		default:
		}
		return got != ""
	}, 10*time.Second)
	if at := n.attempts(); at[0] != "mini-01.local:8080" || at[len(at)-1] != "100.100.0.10:8080" {
		t.Fatalf("dialed %v", at)
	}
	if impostor.requestCount() != 0 {
		t.Fatalf("the impostor got %d requests", impostor.requestCount())
	}
	if st, _ := LoadHubAddresses(a.Paths); st.LastConnected != "https://100.100.0.10:8080" {
		t.Fatalf("remembered %q", st.LastConnected)
	}
}

// Impostors on every address: nothing is ever accepted and none of them gets
// a request; the agent keeps trying the hub's addresses with its backoff.
func TestPinMismatchEverywhereNeverAccepted(t *testing.T) {
	hub, impostor := newFakeHub(t), newFakeHub(t)
	n := &fakeNet{routes: map[string]string{"mini-01.local:8080": impostor.srv.Listener.Addr().String(),
		"100.100.0.10:8080": impostor.srv.Listener.Addr().String()}}
	list := []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}}
	a := testAddrAgent(t, t.TempDir(), "https://mini-01.local:8080", hub.fp, list, n)
	runFor(t, a, func() bool { return len(n.attempts()) >= 6 }, 5*time.Second)
	seen := map[string]bool{}
	for _, d := range n.attempts() {
		seen[d] = true
	}
	if !seen["mini-01.local:8080"] || !seen["100.100.0.10:8080"] {
		t.Fatalf("dialed %v", n.attempts())
	}
	if impostor.requestCount() != 0 || hub.requestCount() != 0 {
		t.Fatalf("requests: impostor %d, hub %d", impostor.requestCount(), hub.requestCount())
	}
	if st, _ := LoadHubAddresses(a.Paths); st.LastConnected != "" {
		t.Fatalf("remembered %q", st.LastConnected)
	}
}

// The hub answers 401 (the machine was removed, or its token replaced):
// that's the hub talking, so no other address is tried.
func TestUnauthorizedStaysPut(t *testing.T) {
	hub, other := newFakeHub(t), newFakeHub(t)
	hub.status = http.StatusUnauthorized
	n := &fakeNet{routes: map[string]string{"mini-01.local:8080": hub.srv.Listener.Addr().String(), "100.100.0.10:8080": other.srv.Listener.Addr().String()}}
	a := testAddrAgent(t, t.TempDir(), "https://mini-01.local:8080", hub.fp,
		[]protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}}, n)
	reached, err := a.runSession(context.Background(), a.addrs.current().URL)
	if !reached || !errors.Is(err, errUnauthorized) {
		t.Fatalf("reached %v err %v", reached, err)
	}
	runFor(t, a, func() bool { return hub.requestCount() >= 5 }, 5*time.Second)
	for _, d := range n.attempts() {
		if d != "mini-01.local:8080" {
			t.Fatalf("tried %s after a 401", d)
		}
	}
	if other.requestCount() != 0 {
		t.Fatal("the other address was used")
	}
}

// In CA mode the list is kept but never used: only the enrolled address.
func TestCAModeUsesOnlyTheEnrolledAddress(t *testing.T) {
	n := &fakeNet{routes: map[string]string{}}
	paths := DefaultPaths(t.TempDir())
	SaveHubAddresses(paths, HubAddressState{HubID: "hub_1", Addresses: []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}}})
	a := testAddrAgent(t, filepath.Dir(paths.StateDir), "https://hub.example.com", "", nil, n)
	a.Config.HubCA = "system"
	runFor(t, a, func() bool { return len(n.attempts()) >= 3 }, 5*time.Second)
	for _, d := range n.attempts() {
		if d != "hub.example.com:443" {
			t.Fatalf("CA mode dialed %s", d)
		}
	}
	s := DescribeHubAddresses(paths, a.Config)
	if s.Fallback || len(s.Candidates) != 1 || len(s.FromHub) != 1 || !strings.Contains(s.Note, "certificate authority") {
		t.Fatalf("status %+v", s)
	}
}

// The hub sends its list in welcome and again when it changes; both are kept.
func TestLearnsFromWelcomeAndUpdates(t *testing.T) {
	hub := newFakeHub(t)
	hub.welcome = []protocol.HubAddress{{URL: "https://mini-01.local:8080", Kind: "lan"}}
	hub.later = []protocol.HubAddress{{URL: "https://paddock-hub.tailnet-example.ts.net:8080", Kind: "tailnet"}, {URL: "https://mini-01.local:8080", Kind: "lan"}}
	n := &fakeNet{routes: map[string]string{"mini-01.local:8080": hub.srv.Listener.Addr().String()}}
	a := testAddrAgent(t, t.TempDir(), "https://mini-01.local:8080", hub.fp, nil, n)
	runFor(t, a, func() bool {
		st, _ := LoadHubAddresses(a.Paths)
		return protocol.SameHubAddresses(st.Addresses, hub.later)
	}, 10*time.Second)
	st, _ := LoadHubAddresses(a.Paths)
	if !protocol.SameHubAddresses(st.Addresses, hub.later) || st.LastConnected != "https://mini-01.local:8080" || st.Fingerprint != tlspin.Normalize(hub.fp) {
		t.Fatalf("state %+v", st)
	}
	s := DescribeHubAddresses(a.Paths, a.Config)
	if !s.Fallback || s.InUse != "https://mini-01.local:8080" || len(s.Candidates) != 2 || !s.Candidates[0].Enrolled ||
		s.Candidates[1].URL != "https://paddock-hub.tailnet-example.ts.net:8080" {
		t.Fatalf("status %+v", s)
	}
}

// Enrolling again at another of the hub's addresses (Add Machine now
// offers the tailnet one) proves the record with the current token, under
// the same pinned key only.
func TestSameHubURLForEnrollAgain(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HubURL, cfg.HubCertFingerprint = "https://mini-01.local:8080", "ab12"
	known := HubAddressState{HubID: "hub_1", Fingerprint: "ab12", Addresses: []protocol.HubAddress{{URL: "https://100.100.0.10:8080", Kind: "tailnet"}, {URL: "http://127.0.0.1:8080", Kind: "lan"}}}
	for u, want := range map[string]bool{
		"https://mini-01.local:8080":  true,  // the saved URL, as before
		"https://100.100.0.10:8080":   true,  // another address of the same hub, same key
		"https://198.51.100.7:8080":   false, // not one of its addresses
		"http://127.0.0.1:8080":       false, // no pin over http
		"https://hub.example.com":     false,
		"https://100.100.0.10:8080/x": false,
	} {
		if got := sameHubURL(cfg, known, u); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
	other := cfg
	other.HubCertFingerprint = "cd34" // the command pins another key: another hub
	if sameHubURL(other, known, "https://100.100.0.10:8080") {
		t.Error("token sent under another key")
	}
	ca := cfg
	ca.HubCertFingerprint, ca.HubCA = "", "system"
	if sameHubURL(ca, known, "https://100.100.0.10:8080") {
		t.Error("token sent to a listed address in CA mode")
	}
}
