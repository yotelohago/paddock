package api

import (
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func (h *harness) pair(t *testing.T, s *testSigner, name string) protocol.PairResponse {
	t.Helper()
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: s.pub, DeviceName: name}, &pr); c != 201 {
		t.Fatalf("pair %s: %d", name, c)
	}
	return pr
}

func keySet(version int, issued time.Time, keys ...*testSigner) protocol.KeySetPayload {
	p := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: testHubID, Version: version, IssuedAt: issued}
	for _, k := range keys {
		p.Keys = append(p.Keys, protocol.AdminKey{KeyID: k.keyID, PublicKey: k.pub})
	}
	return p
}

func TestAdminDeviceApprovalAndRemoval(t *testing.T) {
	h := newHarness(t)
	a, b := newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	prB := h.pair(t, b, "Mini")
	if !prA.Approved || prB.Approved {
		t.Fatalf("first Mac approved, second pending: %v %v", prA.Approved, prB.Approved)
	}

	var d protocol.AdminDevices
	if c := h.do("GET", "/api/v1/admin-devices", prA.AdminToken, nil, &d); c != 200 || d.KeySetVersion != 0 || len(d.Devices) != 2 ||
		d.Devices[0].Status != "approved" || d.Devices[1].Status != "pending" {
		t.Fatalf("devices: %d %+v", c, d)
	}

	// A connected agent trusts A only (pinned at enrollment).
	enr := enrollMachine(t, h, "HW-1")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	if w.KeySet != nil || len(w.AdminKeys) != 1 {
		t.Fatalf("welcome before any key set: %+v", w)
	}

	now := h.clock.Now()
	post := func(token string, s protocol.Signed) int {
		return h.do("POST", "/api/v1/admin-devices/keyset", token, s, &d)
	}
	// The pending Mac can't approve itself; versions and freshness are enforced.
	if c := post(prB.AdminToken, b.sign(t, keySet(1, now, a, b))); c != 403 {
		t.Fatalf("self-approval by the pending Mac: %d", c)
	}
	if c := post(prA.AdminToken, a.sign(t, keySet(2, now, a, b))); c != 409 {
		t.Fatalf("skipping a version: %d", c)
	}
	if c := post(prA.AdminToken, a.sign(t, keySet(1, now.Add(-time.Hour), a, b))); c != 400 {
		t.Fatalf("stale key set: %d", c)
	}
	stranger := newSigner(t)
	if c := post(prA.AdminToken, a.sign(t, keySet(1, now, a, stranger))); c != 400 {
		t.Fatalf("a key that never paired: %d", c)
	}

	// A approves B: the agent gets the signed set right away.
	v1 := a.sign(t, keySet(1, now, a, b))
	if c := post(prA.AdminToken, v1); c != 200 || d.KeySetVersion != 1 || d.Devices[1].Status != "approved" {
		t.Fatalf("approve: %d %+v", c, d)
	}
	var upd protocol.AdminKeysUpdate
	readUntil(t, agent, protocol.TypeAdminKeys, &upd)
	if upd.KeySet != v1 {
		t.Fatal("agent got a different key set than the one signed")
	}
	// Reconnecting agents get it in welcome.
	agent.CloseNow()
	agent2 := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent2.CloseNow()
	send(t, agent2, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	readUntil(t, agent2, protocol.TypeWelcome, &w)
	if w.KeySet == nil || *w.KeySet != v1 || len(w.AdminKeys) != 2 {
		t.Fatalf("welcome after approval: %+v", w)
	}

	// B (now approved) removes A: A's token stops working.
	if c := post(prB.AdminToken, b.sign(t, keySet(2, now, b))); c != 200 || d.KeySetVersion != 2 || d.Devices[0].Status != "revoked" {
		t.Fatalf("remove A: %d %+v", c, d)
	}
	if c := h.do("GET", "/api/v1/machines", prA.AdminToken, nil, nil); c != 401 {
		t.Fatalf("removed Mac's token still works: %d", c)
	}
	// An empty set is never accepted (there must always be an admin).
	if c := post(prB.AdminToken, b.sign(t, protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: testHubID, Version: 3, IssuedAt: now})); c != 400 {
		t.Fatalf("empty key set: %d", c)
	}

	// Declining a pending Mac needs no signature; approved ones can't be declined.
	c3 := newSigner(t)
	h.pair(t, c3, "Spare")
	if c := h.do("POST", "/api/v1/admin-devices/"+c3.keyID+"/decline", prB.AdminToken, nil, &d); c != 200 || d.Devices[2].Status != "revoked" {
		t.Fatalf("decline: %d %+v", c, d)
	}
	if c := h.do("POST", "/api/v1/admin-devices/"+b.keyID+"/decline", prB.AdminToken, nil, nil); c != 404 {
		t.Fatalf("declining an approved Mac: %d", c)
	}

	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit?limit=10", prB.AdminToken, nil, &audit)
	got := []string{}
	for _, e := range audit {
		got = append(got, e.Action)
	}
	if !strings.HasPrefix(strings.Join(got, ","), "admin.decline,admin.pair,admin.keyset,admin.keyset") {
		t.Fatalf("audit: %v", got)
	}
}
