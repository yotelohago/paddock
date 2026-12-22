package api

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func ptrS(s string) *string { return &s }

func TestRelayFor(t *testing.T) {
	ifs := []protocol.Interface{
		{Name: "utun4", IPv4: []string{"100.101.102.103"}, IPv4CIDRs: []string{"100.101.102.103/32"}, IsTailscale: true},
		{Name: "en1", IPv4: []string{"198.51.100.10"}, IPv4CIDRs: []string{"198.51.100.10/24"}},
		{Name: "en0", IPv4: []string{"192.0.2.20"}, IPv4CIDRs: []string{"192.0.2.20/24"}, Primary: true},
	}
	r, ok := RelayFor("M1", "mini", ifs, []netip.Addr{netip.MustParseAddr("198.51.100.77")})
	if !ok || !r.SameSubnet || r.Interface != "en1" || r.Broadcast != "198.51.100.255" || r.Address != "198.51.100.10/24" {
		t.Fatalf("%+v", r)
	}
	r, ok = RelayFor("M1", "mini", ifs, []netip.Addr{netip.MustParseAddr("203.0.113.5")})
	if !ok || r.SameSubnet || r.Interface != "en0" || r.Broadcast != "192.0.2.255" {
		t.Fatalf("fallback must be the primary interface: %+v", r)
	}
	// Older agents (no prefixes) can't relay: no broadcast address known.
	if _, ok := RelayFor("M1", "old", []protocol.Interface{{Name: "en0", IPv4: []string{"192.0.2.20"}}}, nil); ok {
		t.Fatal("no prefix, no relay")
	}
}

func TestWakeTargets(t *testing.T) {
	ts, ips := WakeTargets([]protocol.Interface{
		{Name: "en1", IPv4: []string{}, MAC: ptrS("A4-FC-14-00-00-09")},
		{Name: "en0", IPv4: []string{"192.0.2.31"}, MAC: ptrS("a4:fc:14:00:00:02"), Primary: true},
		{Name: "utun4", IPv4: []string{"100.64.0.1"}, IsTailscale: true},
		{Name: "bridge0", IPv4: []string{}, MAC: ptrS("00:00:00:00:00:00")}, // not a card
		{Name: "en2", IPv4: []string{}, MAC: ptrS("a4:fc:14:00:00:02")},      // same card twice
	})
	if len(ts) != 2 || ts[0].MAC != "a4:fc:14:00:00:02" || ts[0].IPv4 != "192.0.2.31" || ts[1].MAC != "a4:fc:14:00:00:09" {
		t.Fatalf("%+v", ts)
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.31" {
		t.Fatalf("%v", ips)
	}
}

// connectWith connects an enrolled agent, says hello and sends its inventory.
func connectWith(t *testing.T, h *harness, token string, inv protocol.Inventory) *websocket.Conn {
	t.Helper()
	c := h.dial("/agent/v1/connect", token)
	send(t, c, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	inv.AgentVersion, inv.CollectedAt, inv.Errors = "0.5.0", h.clock.Now(), map[string]string{}
	send(t, c, protocol.TypeInventory, inv)
	return c
}

func relayInventory(cidr, mac string, caps ...string) protocol.Inventory {
	ip, _, _ := splitCIDR(cidr)
	return protocol.Inventory{Interfaces: []protocol.Interface{{Name: "eth0", IPv4: []string{ip}, IPv6: []string{}, IPv4CIDRs: []string{cidr}, MAC: ptrS(mac), Primary: true}},
		AgentInstall: &protocol.AgentInstall{Kind: protocol.InstallTarball, Capabilities: caps}}
}

func splitCIDR(c string) (string, int, error) {
	p, err := netip.ParsePrefix(c)
	return p.Addr().String(), p.Bits(), err
}

func TestWakeRelaysEndpoint(t *testing.T) {
	h := newHarness(t)
	target := enrollMachine(t, h, "HW-T")
	near := enrollMachine(t, h, "HW-NEAR")
	far := enrollMachine(t, h, "HW-FAR")
	old := enrollMachine(t, h, "HW-OLD")

	tc := connectWith(t, h, target.AgentToken, relayInventory("192.0.2.31/24", "a4:fc:14:00:00:02", protocol.KindUpdateAgent, protocol.KindWakeOnLan))
	defer tc.CloseNow()
	nc := connectWith(t, h, near.AgentToken, relayInventory("192.0.2.20/24", "a4:fc:14:00:00:03", protocol.KindUpdateAgent, protocol.KindWakeOnLan))
	defer nc.CloseNow()
	fc := connectWith(t, h, far.AgentToken, relayInventory("198.51.100.10/24", "a4:fc:14:00:00:04", protocol.KindWakeOnLan))
	defer fc.CloseNow()
	oc := connectWith(t, h, old.AgentToken, relayInventory("192.0.2.40/24", "a4:fc:14:00:00:05", protocol.KindUpdateAgent)) // predates wakeOnLan
	defer oc.CloseNow()

	var got protocol.WakeRelays
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got = protocol.WakeRelays{}
		if code := h.do("GET", "/api/v1/wake-relays?machineId="+target.AgentID, adminToken, nil, &got); code != 200 {
			t.Fatalf("code %d", code)
		}
		if len(got.Relays) == 2 && len(got.Targets) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(got.Targets) != 1 || got.Targets[0].MAC != "a4:fc:14:00:00:02" {
		t.Fatalf("targets %+v", got.Targets)
	}
	if len(got.Relays) != 2 || got.Relays[0].MachineID != near.AgentID || !got.Relays[0].SameSubnet || got.Relays[0].Broadcast != "192.0.2.255" ||
		got.Relays[1].MachineID != far.AgentID || got.Relays[1].SameSubnet {
		t.Fatalf("relays %+v", got.Relays)
	}
	// A system without an agent: by IP.
	got = protocol.WakeRelays{}
	h.do("GET", "/api/v1/wake-relays?ip=198.51.100.99", adminToken, nil, &got)
	if len(got.Targets) != 0 || len(got.Relays) != 3 || got.Relays[0].MachineID != far.AgentID || !got.Relays[0].SameSubnet {
		t.Fatalf("by ip %+v", got)
	}
	for _, q := range []string{"", "?ip=nope", "?ip=2001:db8::1"} {
		if code := h.do("GET", "/api/v1/wake-relays"+q, adminToken, nil, nil); code != 400 {
			t.Fatalf("%q: %d", q, code)
		}
	}
	if code := h.do("GET", "/api/v1/wake-relays?machineId=nope", adminToken, nil, nil); code != 404 {
		t.Fatalf("unknown machine: %d", code)
	}
	if code := h.do("GET", "/api/v1/wake-relays?ip=192.0.2.1", "", nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
}

func TestPublicIPSettingReachesAgents(t *testing.T) {
	h := newHarness(t)
	h.api.Agents.PublicIP = func() bool { return h.api.Settings.Get().PublicIPLookup }
	m := enrollMachine(t, h, "HW-P")
	c := connectWith(t, h, m.AgentToken, protocol.Inventory{})
	defer c.CloseNow()
	watch := func() protocol.Watch {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var env protocol.Envelope
			json.Unmarshal(b, &env)
			if env.Type == protocol.TypeWatch {
				var w protocol.Watch
				json.Unmarshal(env.Payload, &w)
				return w
			}
		}
	}
	if w := watch(); w.PublicIP {
		t.Fatal("off by default")
	}
	s := h.api.Settings.Get()
	s.PublicIPLookup = true
	if code := h.do("PUT", "/api/v1/settings", adminToken, s, nil); code != 200 {
		t.Fatalf("put %d", code)
	}
	if w := watch(); !w.PublicIP {
		t.Fatal("setting on: agents told at once")
	}
}
