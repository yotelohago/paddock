package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// pair pairs s with a fresh code, proving it holds the key (as apps do).
func (h *harness) pair(t *testing.T, s *testSigner, name string) protocol.PairResponse {
	t.Helper()
	code := h.pairingCode(t)
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: s.pub, DeviceName: name,
		Proof: s.signRaw(t, protocol.PairProofMessage(code))}, &pr); c != 201 {
		t.Fatalf("pair %s: %d", name, c)
	}
	return pr
}

// signRaw: base64 DER signature over exactly b.
func (s *testSigner) signRaw(t *testing.T, b []byte) string {
	sum := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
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

// Recovery: the only approved Mac lost its key. A new Mac pairs (pending), the
// hub owner runs `paddock hub admins reset`, and agents can fetch the approved
// public keys to re-pin locally.
func TestAdminKeysResetRecovery(t *testing.T) {
	h := newHarness(t)
	lost, fresh := newSigner(t), newSigner(t)
	prLost := h.pair(t, lost, "Old key")
	prFresh := h.pair(t, fresh, "Same Mac, new key")
	if prFresh.Approved {
		t.Fatal("a second key must start pending")
	}
	enr := enrollMachine(t, h, "HW-R")

	var got struct {
		HubID     string              `json:"hubId"`
		AdminKeys []protocol.AdminKey `json:"adminKeys"`
	}
	if c := h.do("GET", "/agent/v1/admin-keys", "", nil, &got); c != 401 {
		t.Fatalf("no agent token: %d", c)
	}
	if c := h.do("GET", "/agent/v1/admin-keys", prLost.AdminToken, nil, &got); c != 401 {
		t.Fatalf("an admin token is not an agent token: %d", c)
	}

	ctx := context.Background()
	if err := h.st.ResetAdminKeys(ctx, []string{"not-paired"}, h.clock.Now()); err == nil {
		t.Fatal("reset to an unpaired key")
	}
	if err := h.st.ResetAdminKeys(ctx, []string{fresh.keyID}, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if c := h.do("GET", "/agent/v1/admin-keys", enr.AgentToken, nil, &got); c != 200 || got.HubID != testHubID ||
		len(got.AdminKeys) != 1 || got.AdminKeys[0].KeyID != fresh.keyID || got.AdminKeys[0].PublicKey != fresh.pub {
		t.Fatalf("agent admin keys: %d %+v", c, got)
	}
	// The lost key is removed: its admin token no longer works.
	if c := h.do("GET", "/api/v1/admin-devices", prLost.AdminToken, nil, nil); c != 401 {
		t.Fatalf("lost key's token still works: %d", c)
	}
	var d protocol.AdminDevices
	if c := h.do("GET", "/api/v1/admin-devices", prFresh.AdminToken, nil, &d); c != 200 {
		t.Fatalf("fresh key: %d", c)
	}
	for _, dev := range d.Devices {
		want := map[string]string{lost.keyID: "revoked", fresh.keyID: "approved"}[dev.KeyID]
		if dev.Status != want {
			t.Fatalf("%s: %s, want %s", dev.DeviceName, dev.Status, want)
		}
	}
}

func TestPairRefusesPublishedTestKey(t *testing.T) {
	h := newHarness(t)
	raw, err := os.ReadFile("../../../../protocol/fixtures/signing/batch.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ PublicKey string }
	json.Unmarshal(raw, &f)
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: f.PublicKey, DeviceName: "x"}, nil); c != 400 {
		t.Fatalf("pairing the published test key: %d", c)
	}
}

// Leaving a hub: an approved device removes itself with a key set signed by
// the very key it removes. The hub accepts it (the key is trusted when the set
// is checked), relays it to agents, marks the key revoked and ends its admin
// token. A pending device declines itself with its own token.
func TestAdminDeviceRemovesItself(t *testing.T) {
	h := newHarness(t)
	a, b, tab := newSigner(t), newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	prB := h.pair(t, b, "Phone")
	prC := h.pair(t, tab, "Tablet")

	enr := enrollMachine(t, h, "HW-L")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)

	var d protocol.AdminDevices
	now := h.clock.Now()
	if c := h.do("POST", "/api/v1/admin-devices/keyset", prA.AdminToken, a.sign(t, keySet(1, now, a, b)), &d); c != 200 {
		t.Fatalf("approve B: %d", c)
	}
	var upd protocol.AdminKeysUpdate
	readUntil(t, agent, protocol.TypeAdminKeys, &upd)

	// B leaves: the set lists every approved key except B's, signed by B.
	leave := b.sign(t, keySet(2, now, a))
	if c := h.do("POST", "/api/v1/admin-devices/keyset", prB.AdminToken, leave, &d); c != 200 || d.KeySetVersion != 2 {
		t.Fatalf("self-removal: %d %+v", c, d)
	}
	for _, dev := range d.Devices {
		want := map[string]string{a.keyID: "approved", b.keyID: "revoked", tab.keyID: "pending"}[dev.KeyID]
		if dev.Status != want {
			t.Fatalf("%s: %s, want %s", dev.DeviceName, dev.Status, want)
		}
	}
	readUntil(t, agent, protocol.TypeAdminKeys, &upd)
	if upd.KeySet != leave {
		t.Fatal("agent got a different key set than the self-removal")
	}
	if c := h.do("GET", "/api/v1/machines", prB.AdminToken, nil, nil); c != 401 {
		t.Fatalf("the removed device's token still works: %d", c)
	}
	// B's key is no longer trusted: it can't sign another set.
	if c := h.do("POST", "/api/v1/admin-devices/keyset", prA.AdminToken, b.sign(t, keySet(3, now, a)), nil); c != 403 {
		t.Fatalf("a set signed by the removed key: %d", c)
	}

	// The pending C declines itself with its own token, then that token stops working.
	if c := h.do("POST", "/api/v1/admin-devices/"+tab.keyID+"/decline", prC.AdminToken, nil, &d); c != 200 {
		t.Fatalf("self-decline: %d", c)
	}
	if c := h.do("GET", "/api/v1/machines", prC.AdminToken, nil, nil); c != 401 {
		t.Fatalf("the declined device's token still works: %d", c)
	}
	if c := h.do("GET", "/api/v1/admin-devices", prA.AdminToken, nil, &d); c != 200 || d.KeySetVersion != 2 {
		t.Fatalf("A after: %d %+v", c, d)
	}
}

// A removed or declined device that pairs again gets a new token; its old
// tokens stay revoked, also once it is approved again, so they can never
// regain scopes.
func TestRepairedKeyKeepsOldTokensRevoked(t *testing.T) {
	h := newHarness(t)
	a, b, c := newSigner(t), newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	prB := h.pair(t, b, "Mini")
	prC := h.pair(t, c, "Spare")
	now := h.clock.Now()
	var d protocol.AdminDevices
	if code := h.do("POST", "/api/v1/admin-devices/keyset", prA.AdminToken, a.sign(t, keySet(1, now, a, b)), &d); code != 200 {
		t.Fatalf("v1: %d", code)
	}
	if code := h.do("POST", "/api/v1/admin-devices/keyset", prA.AdminToken, a.sign(t, keySet(2, now, a)), &d); code != 200 {
		t.Fatalf("v2 removes B: %d", code)
	}
	if code := h.do("POST", "/api/v1/admin-devices/"+c.keyID+"/decline", prA.AdminToken, nil, &d); code != 200 {
		t.Fatalf("decline C: %d", code)
	}
	prB2 := h.pair(t, b, "Mini")
	prC2 := h.pair(t, c, "Spare")
	if code := h.do("POST", "/api/v1/admin-devices/keyset", prA.AdminToken, a.sign(t, keySet(3, now, a, b, c)), &d); code != 200 {
		t.Fatalf("v3 approves B and C again: %d", code)
	}
	for _, old := range []string{prB.AdminToken, prC.AdminToken} {
		if code := h.do("GET", "/api/v1/machines", old, nil, nil); code != 401 {
			t.Fatalf("an old token works again: %d", code)
		}
	}
	for _, cur := range []string{prB2.AdminToken, prC2.AdminToken} {
		if code := h.do("GET", "/api/v1/machines", cur, nil, nil); code != 200 {
			t.Fatalf("the new token: %d", code)
		}
	}
}

// After `paddock hub admins reset`, the kept key isn't in the last signed
// set (only A and B are), yet it must be able to sign the next one: the hub
// checks key sets against the reset keys until a signed set ends the reset.
func TestKeySetAfterResetAccepted(t *testing.T) {
	h := newHarness(t)
	a, b, c := newSigner(t), newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	h.pair(t, b, "Mini")
	h.approve(t, a, prA.AdminToken, member{a, ""}, member{b, protocol.RoleViewer})
	prC := h.pair(t, c, "New Mac")
	if code := h.postKeySet(t, c, prC.AdminToken, member{c, ""}); code != 403 {
		t.Fatalf("a pending key signs a set before any reset: %d", code)
	}
	ctx := context.Background()
	if err := h.st.ResetAdminKeys(ctx, []string{c.keyID}, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := h.api.SyncRoles(ctx); err != nil { // the hub restarts after a reset
		t.Fatal(err)
	}
	var info map[string]any
	if code := h.do("GET", "/api/v1/hub", prC.AdminToken, nil, &info); code != 200 || info["role"] != protocol.RoleOwner {
		t.Fatalf("reset key's role: %d %v", code, info["role"])
	}
	if code := h.postKeySet(t, c, prC.AdminToken, member{c, ""}, member{b, protocol.RoleViewer}); code != 400 {
		t.Fatalf("a set with a removed key: %d", code) // b was revoked by the reset
	}
	var d protocol.AdminDevices
	p := keySet(2, h.clock.Now(), c)
	if code := h.do("POST", "/api/v1/admin-devices/keyset", prC.AdminToken, c.sign(t, p), &d); code != 200 || d.KeySetVersion != 2 {
		t.Fatalf("v2 signed by the reset key: %d %+v", code, d)
	}
	// The signed set ends the reset: from now on only signed sets count.
	rows, _ := h.st.ListAdminKeys(ctx)
	for _, k := range rows {
		if k.ResetAt != nil {
			t.Fatalf("%s still marked reset", k.DeviceName)
		}
	}
	if code := h.postKeySet(t, b, prC.AdminToken, member{b, ""}); code != 403 {
		t.Fatalf("a set signed by a key the reset removed: %d", code)
	}
}

// Enrollment and /agent/v1/admin-keys carry the latest signed key set with
// the unsigned keys: agents take roles only from it (SPEC §34.2).
func TestAgentsGetTheLatestSignedSet(t *testing.T) {
	h := newHarness(t)
	a, b := newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	h.pair(t, b, "Mini")
	if enr := enrollMachine(t, h, "HW-0"); enr.KeySet != nil {
		t.Fatalf("a key set before any: %+v", enr.KeySet)
	}
	h.approve(t, a, prA.AdminToken, member{a, ""}, member{b, protocol.RoleViewer})
	_, latest, _ := h.st.CurrentKeySet(context.Background())
	enr := enrollMachine(t, h, "HW-1")
	if enr.KeySet == nil || *enr.KeySet != *latest {
		t.Fatalf("enroll: %+v", enr.KeySet)
	}
	var got protocol.AgentAdminKeys
	if c := h.do("GET", "/agent/v1/admin-keys", enr.AgentToken, nil, &got); c != 200 || got.KeySet == nil || *got.KeySet != *latest || len(got.AdminKeys) != 2 {
		t.Fatalf("admin-keys: %d %+v", c, got)
	}
}

// Pairing a key the hub already has needs proof that the device holds it:
// with only a pairing code and an approved Mac's public key (which every
// admin device sees), nobody gets a token for that key id, renames it or
// brings a removed key back. A new key may still pair without proof (older
// apps).
func TestPairExistingKeyNeedsProof(t *testing.T) {
	h := newHarness(t)
	a, b, attacker := newSigner(t), newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	h.pair(t, b, "Mini")
	h.approve(t, a, prA.AdminToken, member{a, ""}, member{b, protocol.RoleViewer})
	h.approve(t, a, prA.AdminToken, member{a, ""}) // b removed

	try := func(pub, name, proof string) int {
		return h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: pub, DeviceName: name, Proof: proof}, nil)
	}
	if c := try(a.pub, "Evil", ""); c != 409 {
		t.Fatalf("approved key without proof: %d", c)
	}
	if c := try(b.pub, "Evil", ""); c != 409 {
		t.Fatalf("removed key without proof: %d", c)
	}
	code := h.pairingCode(t)
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: a.pub, DeviceName: "Evil",
		Proof: attacker.signRaw(t, protocol.PairProofMessage(code))}, nil); c != 400 {
		t.Fatalf("someone else's proof: %d", c)
	}
	rows, _ := h.st.ListAdminKeys(context.Background())
	for _, k := range rows {
		if k.DeviceName == "Evil" || (k.KeyID == b.keyID && k.RevokedAt == nil) {
			t.Fatalf("an unproven pair changed %+v", k)
		}
	}
	// The real devices may pair again (b comes back pending).
	if pr := h.pair(t, a, "Air"); !pr.Approved {
		t.Fatal("a proven re-pair of an approved key")
	}
	if pr := h.pair(t, b, "Mini"); pr.Approved {
		t.Fatal("a removed key pairs again as pending")
	}
	if c := try(newSigner(t).pub, "Old app", ""); c != 201 {
		t.Fatalf("a new key without proof: %d", c)
	}
}

// A device that pairs again keeps one working token (SPEC §4.1): its new
// token's first use ends the key's older ones. Until then the old token
// keeps working (an app that refuses the pairing, or a key change the person
// never accepts, never uses the new one), an old token never ends a newer
// one, and other devices' tokens are left alone.
func TestPairAgainRetiresOlderTokensOnFirstUse(t *testing.T) {
	h := newHarness(t)
	a, b := newSigner(t), newSigner(t)
	first := h.pair(t, a, "Air").AdminToken
	other := h.pair(t, b, "Mini").AdminToken
	hub := func(tok string) int { return h.do("GET", "/api/v1/hub", tok, nil, nil) }
	if hub(first) != 200 || hub(other) != 200 {
		t.Fatal("tokens before pairing again")
	}

	h.clock.Advance(time.Minute)
	unused := h.pair(t, a, "Air").AdminToken // never used: the app didn't save it
	if hub(first) != 200 {
		t.Fatal("pairing again alone ended the old token")
	}
	h.clock.Advance(time.Minute)
	second := h.pair(t, a, "Air").AdminToken
	if hub(first) != 200 {
		t.Fatal("old token before the new one is used")
	}
	if hub(second) != 200 {
		t.Fatal("new token")
	}
	if hub(first) != 401 || hub(unused) != 401 {
		t.Fatalf("older tokens after the new one's first use: %d %d", hub(first), hub(unused))
	}
	if hub(second) != 200 || hub(other) != 200 {
		t.Fatal("the new token, or another device's, stopped working")
	}

	// A newer token survives the use of an older one that is still valid.
	h.clock.Advance(time.Minute)
	third := h.pair(t, a, "Air").AdminToken
	if hub(second) != 200 || hub(third) != 200 || hub(second) != 401 {
		t.Fatal("the newest token wins, whatever the order of use")
	}
	var d protocol.AdminDevices
	if c := h.do("GET", "/api/v1/admin-devices", third, nil, &d); c != 200 || len(d.Devices) != 2 || d.Devices[0].Status != "approved" {
		t.Fatalf("pairing again kept the device approved: %d %+v", c, d.Devices)
	}
}

// Clients build key sets only from a chain they verify: the hub keeps every
// accepted set, GET /api/v1/admin-devices returns the latest one exactly as
// signed, and /keysets?after=N the chain after N (from version 1 for 0).
func TestKeySetChainServed(t *testing.T) {
	h := newHarness(t)
	a, b, c := newSigner(t), newSigner(t), newSigner(t)
	prA := h.pair(t, a, "Air")
	h.pair(t, b, "Mini")
	h.pair(t, c, "iPad")
	var posted []protocol.Signed
	for i, keys := range [][]*testSigner{{a, b}, {a, b, c}, {a, c}} {
		s := a.sign(t, keySet(i+1, h.clock.Now(), keys...))
		if code := h.do("POST", "/api/v1/admin-devices/keyset", prA.AdminToken, s, nil); code != 200 {
			t.Fatalf("v%d: %d", i+1, code)
		}
		posted = append(posted, s)
	}
	var d protocol.AdminDevices
	if code := h.do("GET", "/api/v1/admin-devices", prA.AdminToken, nil, &d); code != 200 || d.KeySetVersion != 3 || d.KeySet == nil || *d.KeySet != posted[2] {
		t.Fatalf("admin devices: %d v%d %+v", code, d.KeySetVersion, d.KeySet)
	}
	for _, after := range []int{0, 1, 2, 3} {
		var ks protocol.KeySets
		if code := h.do("GET", fmt.Sprintf("/api/v1/admin-devices/keysets?after=%d", after), prA.AdminToken, nil, &ks); code != 200 {
			t.Fatalf("after=%d: %d", after, code)
		}
		if len(ks.KeySets) != 3-after {
			t.Fatalf("after=%d: %d sets", after, len(ks.KeySets))
		}
		for i, s := range ks.KeySets {
			if s != posted[after+i] {
				t.Fatalf("after=%d: set %d isn't the one signed", after, i)
			}
		}
	}
	var ks protocol.KeySets
	if code := h.do("GET", "/api/v1/admin-devices/keysets", prA.AdminToken, nil, &ks); code != 200 || len(ks.KeySets) != 3 {
		t.Fatalf("default after=0: %d %d", code, len(ks.KeySets))
	}
}
