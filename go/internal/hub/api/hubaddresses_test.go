package api

import (
	"encoding/json"
	"testing"

	"github.com/yotelohago/paddock/go/internal/hub/hubaddr"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Hub addresses (SPEC §4.3): agents get them in welcome and again only when
// they change; admin devices see the same list in GET /api/v1/hub.
func TestHubAddressesReachAgentsAndApps(t *testing.T) {
	h := newHarness(t)
	list := []protocol.HubAddress{{URL: "https://mini-01.local:47800", Kind: protocol.HubAddressLAN}}
	tr := &hubaddr.Tracker{Compute: func() []protocol.HubAddress { return append([]protocol.HubAddress{}, list...) },
		OnChange: func(l []protocol.HubAddress) { h.api.Agents.PushHubAddresses(l) }}
	h.api.Agents.HubAddresses, h.api.Addresses = tr.Current, tr.Current

	enr := enrollMachine(t, h, "HW-ADDR")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	if !protocol.SameHubAddresses(w.HubAddresses, list) {
		t.Fatalf("welcome: %+v", w.HubAddresses)
	}

	// Unchanged: nothing is pushed. Tailscale connects: the new list is.
	if tr.Refresh() {
		t.Fatal("unchanged list pushed")
	}
	list = append([]protocol.HubAddress{{URL: "https://paddock-hub.tailnet-example.ts.net:47800", Kind: protocol.HubAddressTailnet}}, list...)
	if !tr.Refresh() {
		t.Fatal("change not seen")
	}
	var u protocol.HubAddresses
	readUntil(t, agent, protocol.TypeHubAddresses, &u)
	if !protocol.SameHubAddresses(u.Addresses, list) {
		t.Fatalf("pushed: %+v", u.Addresses)
	}

	// The apps: the same list, for any approved device; none while pending.
	var info map[string]json.RawMessage
	if c := h.do("GET", "/api/v1/hub", adminToken, nil, &info); c != 200 {
		t.Fatalf("hub info %d", c)
	}
	var got []protocol.HubAddress
	if err := json.Unmarshal(info["addresses"], &got); err != nil || !protocol.SameHubAddresses(got, list) {
		t.Fatalf("hub info addresses %s %v", info["addresses"], err)
	}
	var typed protocol.HubInfo
	if c := h.do("GET", "/api/v1/hub", adminToken, nil, &typed); c != 200 || len(typed.Addresses) != 2 || typed.HubID != testHubID {
		t.Fatalf("hub info as HubInfo: %d %+v", c, typed)
	}
	owner, waiting := newSigner(t), newSigner(t)
	h.pair(t, owner, "Alex's Mac")
	prWaiting := h.pair(t, waiting, "Alex's iPhone")
	info = nil
	if c := h.do("GET", "/api/v1/hub", prWaiting.AdminToken, nil, &info); c != 200 || string(info["status"]) != `"pending"` {
		t.Fatalf("pending hub info %d %v", c, info)
	}
	if _, ok := info["addresses"]; ok {
		t.Fatal("a device waiting for approval sees the hub's addresses")
	}
}

// With no addresses the hub says so ([]), which an agent tells apart from an
// older hub that sends nothing.
func TestWelcomeSendsAnEmptyList(t *testing.T) {
	h := newHarness(t)
	tr := &hubaddr.Tracker{Compute: func() []protocol.HubAddress { return nil }}
	h.api.Agents.HubAddresses = tr.Current
	enr := enrollMachine(t, h, "HW-NONE")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	var raw map[string]json.RawMessage
	readUntil(t, agent, protocol.TypeWelcome, &raw)
	if string(raw["hubAddresses"]) != "[]" {
		t.Fatalf("hubAddresses %q", raw["hubAddresses"])
	}

	// A hub that doesn't report them (nil) leaves the field out.
	h2 := newHarness(t)
	enr2 := enrollMachine(t, h2, "HW-OLD")
	agent2 := h2.dial("/agent/v1/connect", enr2.AgentToken)
	defer agent2.CloseNow()
	send(t, agent2, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	raw = nil
	readUntil(t, agent2, protocol.TypeWelcome, &raw)
	if _, ok := raw["hubAddresses"]; ok {
		t.Fatalf("hubAddresses sent: %s", raw["hubAddresses"])
	}
}
