package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// SPEC §34.2: the hub serves each admin token only the scopes its key's role
// in the latest signed key set allows.
func TestHubScopesFollowSignedRoles(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	owner, viewer, op, vr, pending := newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	prOwner := h.pair(t, owner, "Alex's Mac")
	prViewer, prOp, prVR := h.pair(t, viewer, "Alex's iPhone"), h.pair(t, op, "Alex's iPad"), h.pair(t, vr, "Alex's PC")
	prPending := h.pair(t, pending, "Lab Mac")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleViewer}, member{op, protocol.RoleOperator},
		member{vr, protocol.RoleVaultReader})

	get := func(token, path string) int { return h.do("GET", path, token, nil, nil) }
	for _, c := range []struct {
		token, method, path string
		want                int
	}{
		{prViewer.AdminToken, "GET", "/api/v1/machines", 200},
		{prViewer.AdminToken, "GET", "/api/v1/audit", 200},
		{prViewer.AdminToken, "GET", "/api/v1/alarms", 200},
		{prViewer.AdminToken, "GET", "/api/v1/vault", 403},
		{prViewer.AdminToken, "GET", "/api/v1/enrollment-tokens", 403},
		{prViewer.AdminToken, "GET", "/api/v1/notify", 403},
		{prVR.AdminToken, "GET", "/api/v1/machines", 403},
		{prVR.AdminToken, "GET", "/api/v1/audit", 403},
		{prPending.AdminToken, "GET", "/api/v1/machines", 403},
		{prPending.AdminToken, "GET", "/api/v1/admin-devices", 403},
		{prPending.AdminToken, "GET", "/api/v1/admin-devices/keysets", 403},
		{prPending.AdminToken, "GET", "/api/v1/admin-keys", 403},
		{prPending.AdminToken, "GET", "/api/v1/hub", 200},
		{prOp.AdminToken, "GET", "/api/v1/mcp-tokens", 403},
		{adminToken, "GET", "/api/v1/enrollment-tokens", 200},
	} {
		if got := get(c.token, c.path); got != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, got, c.want)
		}
	}
	if c := h.do("PUT", "/api/v1/settings", prViewer.AdminToken, protocol.DefaultHubSettings(), nil); c != 403 {
		t.Errorf("viewer changes settings: %d", c)
	}
	if c := h.do("POST", "/api/v1/alarms/acknowledge", prViewer.AdminToken, map[string]string{"alarmId": "x"}, nil); c != 403 {
		t.Errorf("viewer acknowledges: %d", c)
	}
	// Declining: only an owner declines another device; a device may decline itself.
	if c := h.do("POST", "/api/v1/admin-devices/"+pending.keyID+"/decline", prViewer.AdminToken, nil, nil); c != 403 {
		t.Errorf("viewer declines another: %d", c)
	}
	if c := h.do("POST", "/api/v1/admin-devices/"+pending.keyID+"/decline", prPending.AdminToken, nil, nil); c != 200 {
		t.Errorf("declining itself: %d", c)
	}
	// Each device sees its own role.
	var info map[string]any
	h.do("GET", "/api/v1/hub", prOp.AdminToken, nil, &info)
	if info["role"] != protocol.RoleOperator || info["adminKeyId"] != op.keyID {
		t.Errorf("hub info %v", info)
	}
	var d protocol.AdminDevices
	h.do("GET", "/api/v1/admin-devices", prVR.AdminToken, nil, &d)
	roles := map[string]string{}
	for _, x := range d.Devices {
		roles[x.KeyID] = x.Role
	}
	if roles[owner.keyID] != protocol.RoleOwner || roles[vr.keyID] != protocol.RoleVaultReader || d.KeySet == nil {
		t.Errorf("devices %+v", d)
	}
	// A change of role reaches the stored scopes at once.
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleAdmin}, member{op, protocol.RoleOperator},
		member{vr, protocol.RoleVaultReader})
	if got := get(prViewer.AdminToken, "/api/v1/enrollment-tokens"); got != 200 {
		t.Errorf("promoted to admin: %d", got)
	}
	// Scopes are derived again at start (here: from the stored set).
	if err := h.api.SyncRoles(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := get(prViewer.AdminToken, "/api/v1/enrollment-tokens"); got != 200 {
		t.Errorf("after sync: %d", got)
	}
}

func TestKeySetRoleRulesOnTheHub(t *testing.T) {
	h := newHarness(t)
	owner, admin, viewer := newSigner(t), newSigner(t), newSigner(t)
	prOwner := h.pair(t, owner, "Alex's Mac")
	prAdmin, prViewer := h.pair(t, admin, "Alex's MacBook"), h.pair(t, viewer, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{admin, protocol.RoleAdmin}, member{viewer, protocol.RoleViewer})
	if c := h.postKeySet(t, admin, prAdmin.AdminToken, member{owner, ""}, member{admin, protocol.RoleOwner}, member{viewer, protocol.RoleViewer}); c != 403 {
		t.Fatalf("an admin signs a key set: %d", c)
	}
	if c := h.postKeySet(t, owner, prOwner.AdminToken, member{owner, protocol.RoleAdmin}, member{admin, protocol.RoleAdmin}, member{viewer, protocol.RoleViewer}); c != 400 {
		t.Fatalf("the last owner demoted: %d", c)
	}
	// An app too old to know roles would drop them all (= everyone owner).
	if c := h.postKeySet(t, owner, prOwner.AdminToken, member{owner, ""}, member{admin, ""}, member{viewer, ""}); c != 400 {
		t.Fatalf("roles dropped silently: %d", c)
	}
	if c := h.postKeySet(t, viewer, prViewer.AdminToken, member{owner, ""}, member{admin, protocol.RoleAdmin}); c != 200 {
		t.Fatalf("a viewer leaves: %d", c)
	}
	if c := h.do("GET", "/api/v1/machines", prViewer.AdminToken, nil, nil); c != 401 {
		t.Fatalf("after leaving: %d", c)
	}
	var sets protocol.KeySets
	if c := h.do("GET", "/api/v1/admin-devices/keysets?after=0", prAdmin.AdminToken, nil, &sets); c != 200 || len(sets.KeySets) != 2 {
		t.Fatalf("chain %d %d", c, len(sets.KeySets))
	}
}

// Vault writes need vault-write scope; a device that only reads may still
// give up its own wrap. Record signatures pass through untouched.
func TestVaultWriteScope(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	owner, op, vr := newSigner(t), newSigner(t), newSigner(t)
	prOwner, prOp, prVR := h.pair(t, owner, "Alex's Mac"), h.pair(t, op, "Alex's iPad"), h.pair(t, vr, "Alex's PC")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{op, protocol.RoleOperator}, member{vr, protocol.RoleVaultReader})
	if c, _, _ := h.vaultReq("PUT", prOp.AdminToken, 0, fullVault(op.keyID, nil)); c != 403 {
		t.Fatalf("an operator creates the vault: %d", c)
	}
	ownerWrap := map[string]any{"kind": "secureEnclave", "keyId": owner.keyID, "deviceName": "Alex's Mac", "sealed": map[string]string{"box": "WM"}}
	opWrap := map[string]any{"kind": "secureEnclave", "keyId": op.keyID, "deviceName": "Alex's iPad", "sealed": map[string]string{"box": "WO"}}
	recovery := map[string]any{"kind": "recovery", "sealed": map[string]string{"box": "W2"}}
	signed := []map[string]any{{"id": "pw", "revision": 3, "updatedBy": owner.keyID, "updatedAt": "2026-12-21T10:00:00Z",
		"meta": map[string]string{"box": "CIPHERTEXT-META"}, "sig": "SIGNATURE-PASSES-THROUGH"}}
	if c, _, _ := h.vaultReq("PUT", prOwner.AdminToken, 0, fullVault(owner.keyID, map[string]any{"wraps": []any{ownerWrap, opWrap, recovery}, "items": signed})); c != 200 {
		t.Fatalf("owner saves: %d", c)
	}
	_, f, _ := h.vaultReq("GET", prOp.AdminToken, 0, nil)
	if f.Restricted || !strings.Contains(string(f.Document), "SIGNATURE-PASSES-THROUGH") {
		t.Fatalf("operator reads: %+v", f)
	}
	// The operator can't change items, even with a full document.
	if c, _, _ := h.vaultReq("PUT", prOp.AdminToken, 1, fullVault(owner.keyID, map[string]any{"wraps": []any{ownerWrap, opWrap, recovery}})); c != 403 {
		t.Fatalf("an operator writes items: %d", c)
	}
	// A vault reader without a wrap may ask for access.
	_, f, _ = h.vaultReq("GET", prVR.AdminToken, 0, nil)
	if !f.Restricted {
		t.Fatal("vault reader without a wrap reads items")
	}
	var m map[string]any
	json.Unmarshal(f.Document, &m)
	m["requests"] = []any{map[string]any{"keyId": vr.keyID, "deviceName": "Alex's PC", "agreementKey": "A", "signingKey": "S", "signature": "G", "requestedAt": "2026-12-21T11:00:00Z"}}
	ask, _ := json.Marshal(m)
	if c, _, _ := h.vaultReq("PUT", prVR.AdminToken, 1, ask); c != 200 {
		t.Fatalf("vault reader asks: %d", c)
	}
	// The operator gives up its own wrap (leaving, or demoted).
	if c, _, _ := h.vaultReq("PUT", prOp.AdminToken, 2, fullVault(owner.keyID, map[string]any{"wraps": []any{ownerWrap, recovery}})); c != 200 {
		t.Fatalf("operator removes its own wrap: %d", c)
	}
	_, f, _ = h.vaultReq("GET", prOwner.AdminToken, 0, nil)
	doc := string(f.Document)
	if strings.Contains(doc, `"WO"`) || !strings.Contains(doc, "SIGNATURE-PASSES-THROUGH") || !strings.Contains(doc, vr.keyID) {
		t.Fatalf("after leaving: %s", doc)
	}
	au, _ := h.st.ListAudit(context.Background(), 50)
	found := false
	for _, a := range au {
		found = found || a.Action == "vault.removeOwnAccess"
	}
	if !found {
		t.Fatal("not audited")
	}
}

// Events go only to callers with their scope.
func TestEventsFilteredByScope(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	owner, viewer := newSigner(t), newSigner(t)
	prOwner, prViewer := h.pair(t, owner, "Alex's Mac"), h.pair(t, viewer, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleViewer})
	evs := h.dial("/api/v1/events", prViewer.AdminToken)
	defer evs.CloseNow()
	h.vaultReq("PUT", prOwner.AdminToken, 0, fullVault(owner.keyID, nil)) // vault.changed: not for a viewer
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleOperator})
	ctx, cancel := context.WithTimeout(context.Background(), 5e9)
	defer cancel()
	_, b, err := evs.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var env protocol.Envelope
	json.Unmarshal(b, &env)
	if env.Type != protocol.TypeAdminDevicesChanged {
		t.Fatalf("first event for the viewer: %s", env.Type)
	}
	// Now an operator: vault events reach it.
	h.vaultReq("PUT", prOwner.AdminToken, 1, fullVault(owner.keyID, nil))
	var vc protocol.VaultChanged
	nextEvent(t, evs, protocol.TypeVaultChanged, &vc)
	if EventScope("something.new") != protocol.ScopeManageHub || EventScope(protocol.TypeMachineStatus) != protocol.ScopeFleet {
		t.Fatal("event scopes")
	}
}

// A device waiting for approval sees only its waiting screen's inputs: the
// hub's id and its own status (no admin devices, key sets, keys or hub
// details), may decline itself, and on the events stream gets nothing until
// the adminDevices.changed that approves it.
func TestPendingDeviceSeesOnlyItsStatus(t *testing.T) {
	h := newHarness(t)
	owner, waiting := newSigner(t), newSigner(t)
	prOwner, prWaiting := h.pair(t, owner, "Alex's Mac"), h.pair(t, waiting, "Alex's iPhone")
	var info map[string]any
	if c := h.do("GET", "/api/v1/hub", prWaiting.AdminToken, nil, &info); c != 200 {
		t.Fatalf("hub info: %d", c)
	}
	keys, _ := info["adminKeys"].([]any)
	if info["hubId"] != testHubID || info["status"] != protocol.DevicePending || info["adminKeyId"] != waiting.keyID ||
		len(keys) != 0 || info["role"] != nil || info["version"] != nil {
		t.Fatalf("pending hub info: %v", info)
	}
	if c := h.do("POST", "/api/v1/commands", prWaiting.AdminToken, protocol.CommandsRequest{}, nil); c != 403 {
		t.Fatalf("pending device sends commands: %d", c)
	}
	if c := h.do("POST", "/api/v1/admin-devices/keyset", prWaiting.AdminToken, waiting.sign(t, keySet(1, h.clock.Now(), waiting)), nil); c != 403 {
		t.Fatalf("pending device posts a key set: %d", c)
	}
	evs := h.dial("/api/v1/events", prWaiting.AdminToken)
	defer evs.CloseNow()
	other := newSigner(t)
	h.pair(t, other, "Lab Mac") // adminDevices.changed: not for a waiting device
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{waiting, protocol.RoleViewer})
	var d protocol.AdminDevices
	nextEvent(t, evs, protocol.TypeAdminDevicesChanged, &d)
	if d.KeySetVersion != 1 {
		t.Fatalf("the first event a waiting device gets is its approval: %+v", d)
	}
	if c := h.do("GET", "/api/v1/hub", prWaiting.AdminToken, nil, &info); c != 200 || info["status"] != protocol.DeviceApproved || info["role"] != protocol.RoleViewer {
		t.Fatalf("after approval: %d %v", c, info)
	}
}
