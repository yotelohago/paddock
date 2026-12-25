package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/mcp"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func (h *harness) doBody(method, path, token string, body any) (int, string) {
	h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// keyAccess is a key in a test key set with its role ("" = owner) and,
// when customised, its access.
type keyAccess struct {
	s      *testSigner
	role   string
	access []protocol.AccessGrant
}

// signedSet posts the next key set with groups and returns the code and body.
func (h *harness) signedSet(t *testing.T, signer *testSigner, token string, groups []protocol.AccessGroup, members ...keyAccess) (int, string) {
	t.Helper()
	var d protocol.AdminDevices
	if c := h.do("GET", "/api/v1/admin-devices", adminToken, nil, &d); c != 200 {
		t.Fatalf("admin devices: %d", c)
	}
	p := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: testHubID, Version: d.KeySetVersion + 1, IssuedAt: h.clock.Now(), Groups: groups}
	for _, m := range members {
		p.Keys = append(p.Keys, protocol.AdminKey{KeyID: m.s.keyID, PublicKey: m.s.pub, Role: m.role, Access: m.access})
	}
	return h.doBody("POST", "/api/v1/admin-devices/keyset", token, signer.sign(t, p))
}

// vaultReaderPlus is the access of a key with role vault reader (whose
// preset has no fleet permissions, so the rest can be limited to some
// machines) and extra grants.
func vaultReaderPlus(extra ...protocol.AccessGrant) []protocol.AccessGrant {
	return append([]protocol.AccessGrant{{Allow: protocol.Preset(protocol.RoleVaultReader)[0].Allow, Machines: protocol.AllMachines}}, extra...)
}

func onGroup(g string, perms ...string) protocol.AccessGrant {
	return protocol.AccessGrant{Allow: perms, Machines: protocol.MachineScope{Groups: []string{g}}}
}

// SPEC §34.4 on the hub: each scope reaches only the machines of the
// permissions giving it; commands are checked on every target; MCP tokens
// see only what their creator sees; hub-wide endpoints need their own
// permission; old apps that would drop access or groups get 409.
func TestAccessOnTheHub(t *testing.T) {
	h := newHarness(t)
	h.api.MCP = &mcp.Server{Store: h.st, Views: h.api.Views, Settings: h.api.Settings, Clock: h.clock, Bus: h.api.Bus, Version: "test"}
	srv := httptest.NewServer(h.api.Routes())
	defer srv.Close()

	owner, labber, hubber, viewer := newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	prOwner := h.pair(t, owner, "Alex's Mac")
	prLab, prHub, prViewer := h.pair(t, labber, "Alex's iPhone"), h.pair(t, hubber, "Alex's iPad"), h.pair(t, viewer, "Lab PC")
	lab, web := enrollMachine(t, h, "HW-LAB"), enrollMachine(t, h, "HW-WEB")
	groups := []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{lab.AgentID}}}
	labAccess := vaultReaderPlus(onGroup("lab", protocol.PermFleetView, protocol.PermHistoryView, protocol.PermActivityView,
		protocol.PermAlarmsView, protocol.PermAlarmsHandle, protocol.PermCmdPower))
	hubAccess := vaultReaderPlus(onGroup("lab", protocol.PermFleetView),
		protocol.AccessGrant{Allow: []string{protocol.PermTokensMCP}, Machines: protocol.AllMachines})
	members := []keyAccess{{owner, "", nil}, {labber, protocol.RoleVaultReader, labAccess}, {hubber, protocol.RoleVaultReader, hubAccess},
		{viewer, protocol.RoleViewer, nil}}
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, members...); c != 200 {
		t.Fatalf("owner grants access: %d %s", c, body)
	}

	// Fleet reads: the lab device sees the lab machine only.
	var ms []protocol.Machine
	h.do("GET", "/api/v1/machines", prLab.AdminToken, nil, &ms)
	if len(ms) != 1 || ms[0].ID != lab.AgentID {
		t.Fatalf("lab device's fleet: %+v", ms)
	}
	h.do("GET", "/api/v1/machines", prViewer.AdminToken, nil, &ms)
	if len(ms) != 2 {
		t.Fatalf("a viewer without access sees every machine: %d", len(ms))
	}
	for _, c := range []struct {
		path string
		want int
	}{
		{"/api/v1/machines/" + lab.AgentID, 200},
		{"/api/v1/machines/" + web.AgentID, 404},
		{"/api/v1/machines/" + lab.AgentID + "/status-history", 200},
		{"/api/v1/machines/" + web.AgentID + "/status-history", 404},
		{"/api/v1/machines/" + web.AgentID + "/processes", 404},
		{"/api/v1/machines/" + web.AgentID + "/containers", 404},
		{"/api/v1/machines/" + web.AgentID + "/traffic", 404},
		{"/api/v1/wake-relays?machineId=" + web.AgentID, 404},
	} {
		if got := h.do("GET", c.path, prLab.AdminToken, nil, nil); got != c.want {
			t.Errorf("lab device: GET %s: %d, want %d", c.path, got, c.want)
		}
	}

	// Commands: every target must be covered; the whole batch is refused.
	now := h.clock.Now()
	batch := func(s *testSigner, id string, machines ...string) protocol.CommandsRequest {
		p := protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: testHubID, Kind: protocol.KindReboot,
			Args: json.RawMessage(`{}`), RunAs: "root", TimeoutSec: 60, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		for i, m := range machines {
			p.Targets = append(p.Targets, protocol.Target{MachineID: m, CommandID: id + "-" + string(rune('a'+i))})
		}
		return protocol.CommandsRequest{Batch: s.sign(t, p), QueueIfOffline: true}
	}
	if c, body := h.doBody("POST", "/api/v1/commands", prLab.AdminToken, batch(labber, "C1", lab.AgentID, web.AgentID)); c != 403 ||
		!strings.Contains(body, web.AgentID) || strings.Contains(body, lab.AgentID) || !strings.Contains(body, protocol.PermCmdPower) {
		t.Fatalf("a reboot on a machine outside the grant: %d %s", c, body)
	}
	if c := h.do("POST", "/api/v1/commands", prLab.AdminToken, batch(labber, "C2", lab.AgentID), nil); c != 201 {
		t.Fatalf("a granted reboot: %d", c)
	}
	if c := h.do("POST", "/api/v1/commands", prOwner.AdminToken, batch(owner, "C3", web.AgentID), nil); c != 201 {
		t.Fatalf("the owner's reboot: %d", c)
	}
	if c, body := h.doBody("POST", "/api/v1/commands", prViewer.AdminToken, batch(viewer, "C4", lab.AgentID)); c != 403 || !strings.Contains(body, "role") {
		t.Fatalf("a viewer without access: the role's answer: %d %s", c, body)
	}
	// History follows the machines too.
	var cmds []protocol.CommandRecord
	h.do("GET", "/api/v1/commands", prLab.AdminToken, nil, &cmds)
	if len(cmds) != 1 || cmds[0].MachineID != lab.AgentID {
		t.Fatalf("lab device's commands: %+v", cmds)
	}
	if c := h.do("GET", "/api/v1/commands/C3-a", prLab.AdminToken, nil, nil); c != 404 {
		t.Fatalf("another machine's command: %d", c)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", prLab.AdminToken, nil, &audit)
	for _, a := range audit {
		if !slices.Contains(a.Targets, lab.AgentID) || slices.Contains(a.Targets, web.AgentID) {
			t.Fatalf("lab device sees audit entry %s %v", a.Action, a.Targets)
		}
	}
	if len(audit) == 0 {
		t.Fatal("lab device sees no audit entry about its machine")
	}

	// Alarms: handling needs alarms.handle on the alarm's machine.
	if c := h.do("POST", "/api/v1/alarms/acknowledge", prLab.AdminToken, protocol.AlarmActionRequest{RuleID: "r", MachineID: web.AgentID}, nil); c != 403 {
		t.Errorf("acknowledging another machine's alarm: %d", c)
	}
	if c := h.do("POST", "/api/v1/alarms/acknowledge", prLab.AdminToken, protocol.AlarmActionRequest{RuleID: "r", MachineID: lab.AgentID}, nil); c == 403 {
		t.Errorf("acknowledging the lab machine's alarm: %d", c)
	}

	// Hub-wide endpoints need their own permission, not just the scope:
	// tokens.mcp gives manageHub, which isn't hub.settings or hub.machines.
	for _, c := range []struct {
		path string
		want int
	}{
		{"/api/v1/mcp-tokens", 200},
		{"/api/v1/enrollment-tokens", 403},
		{"/api/v1/notify", 403},
		{"/api/v1/notify-tokens", 403},
	} {
		if got := h.do("GET", c.path, prHub.AdminToken, nil, nil); got != c.want {
			t.Errorf("tokens.mcp only: GET %s: %d, want %d", c.path, got, c.want)
		}
	}
	if c := h.do("PUT", "/api/v1/settings", prHub.AdminToken, protocol.DefaultHubSettings(), nil); c != 403 {
		t.Errorf("tokens.mcp only changes settings: %d", c)
	}

	// MCP tokens: only scopes the creator has, and only its machines.
	if c := h.do("POST", "/api/v1/mcp-tokens", prHub.AdminToken, protocol.MCPTokenRequest{Name: "audit", Scopes: []string{protocol.ScopeAuditRead}, ExpiresInDays: 7}, nil); c != 403 {
		t.Fatalf("a token with audit:read from a device without activity.view: %d", c)
	}
	var tc protocol.MCPTokenCreated
	if c := h.do("POST", "/api/v1/mcp-tokens", prHub.AdminToken, protocol.MCPTokenRequest{Name: "lab", Scopes: []string{protocol.ScopeMachinesRead}, ExpiresInDays: 7}, &tc); c != 201 {
		t.Fatalf("MCP token: %d", c)
	}
	res, e := mcpCall(t, srv.URL, tc.Token, "list_machines", map[string]any{})
	if e != "" || res["count"] != float64(1) {
		t.Fatalf("the token's machines: %v %q", res, e)
	}
	if _, e := mcpCall(t, srv.URL, tc.Token, "get_machine", map[string]any{"machine": web.AgentID}); e == "" {
		t.Fatal("the token found a machine its creator doesn't see")
	}
	var static protocol.MCPTokenCreated
	h.do("POST", "/api/v1/mcp-tokens", adminToken, protocol.MCPTokenRequest{Name: "all", Scopes: []string{protocol.ScopeMachinesRead}, ExpiresInDays: 7}, &static)
	if res, _ := mcpCall(t, srv.URL, static.Token, "list_machines", map[string]any{}); res["count"] != float64(2) {
		t.Fatalf("a token without a creator: %v", res)
	}

	// Old apps: a set that drops another key's access, or the groups,
	// without otherwise changing that key: 409 (update Paddock).
	old := []keyAccess{members[0], {labber, protocol.RoleVaultReader, nil}, members[2], members[3]}
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, old...); c != 409 || !strings.Contains(body, "update Paddock") {
		t.Fatalf("dropping access: %d %s", c, body)
	}
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, nil, members...); c != 409 || !strings.Contains(body, "groups") {
		t.Fatalf("dropping the groups: %d %s", c, body)
	}
	// A device leaving keeps everyone's access and the groups.
	if c, _ := h.signedSet(t, viewer, prViewer.AdminToken, nil, members[:3]...); c != 409 {
		t.Fatalf("a viewer leaving drops the groups: %d", c)
	}
	changed := []keyAccess{members[0], {labber, protocol.RoleVaultReader, vaultReaderPlus()}, members[2]}
	if c, _ := h.signedSet(t, viewer, prViewer.AdminToken, groups, changed...); c != 403 {
		t.Fatalf("a viewer leaving changes another's access: %d", c)
	}
	// A role beyond its access.
	tooBig := slices.Clone(members)
	tooBig[1] = keyAccess{labber, protocol.RoleViewer, labAccess}
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, tooBig...); c != 400 || !strings.Contains(body, "role") {
		t.Fatalf("a role beyond its access: %d %s", c, body)
	}
	// Resetting a key to its role: its preset, written as its access;
	// the groups go as an empty list.
	reset := slices.Clone(members)
	reset[1] = keyAccess{labber, protocol.RoleVaultReader, vaultReaderPlus()}
	reset[2] = keyAccess{hubber, protocol.RoleVaultReader, vaultReaderPlus(protocol.AccessGrant{Allow: []string{protocol.PermTokensMCP}, Machines: protocol.AllMachines})}
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, []protocol.AccessGroup{}, reset...); c != 200 {
		t.Fatalf("reset to the preset: %d %s", c, body)
	}
	if c := h.do("GET", "/api/v1/machines", prLab.AdminToken, nil, nil); c != 403 {
		t.Fatalf("a vault reader reads the fleet: %d", c)
	}
	// The token follows its creator's access now, and after a restart.
	if res, _ := mcpCall(t, srv.URL, tc.Token, "list_machines", map[string]any{}); res["count"] != float64(0) {
		t.Fatalf("the token after its creator lost the lab group: %v", res)
	}
	if err := h.api.SyncRoles(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := h.do("GET", "/api/v1/mcp-tokens", prHub.AdminToken, nil, nil); c != 200 {
		t.Fatalf("access after a restart: %d", c)
	}
	if c, body := h.signedSet(t, viewer, prViewer.AdminToken, []protocol.AccessGroup{}, reset[:3]...); c != 200 {
		t.Fatalf("a viewer leaves: %d %s", c, body)
	}
}

// The events stream drops events about machines the device doesn't see.
func TestAccessEventsStream(t *testing.T) {
	h := newHarness(t)
	owner, labber := newSigner(t), newSigner(t)
	prOwner, prLab := h.pair(t, owner, "Alex's Mac"), h.pair(t, labber, "Alex's iPhone")
	lab, web := enrollMachine(t, h, "HW-LAB"), enrollMachine(t, h, "HW-WEB")
	groups := []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{lab.AgentID}}}
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, keyAccess{owner, "", nil},
		keyAccess{labber, protocol.RoleVaultReader, vaultReaderPlus(onGroup("lab", protocol.PermFleetView))}); c != 200 {
		t.Fatalf("key set: %d %s", c, body)
	}
	evs := h.dial("/api/v1/events", prLab.AdminToken)
	defer evs.CloseNow()
	time.Sleep(50 * time.Millisecond)
	for _, id := range []string{web.AgentID, lab.AgentID} {
		if c := h.do("PATCH", "/api/v1/machines/"+id, adminToken, map[string]any{"notes": "x"}, nil); c != 200 {
			t.Fatalf("patch: %d", c)
		}
	}
	var hb protocol.MachineHeartbeatEvent
	nextEvent(t, evs, protocol.TypeMachineHeartbeat, &hb)
	if hb.Machine.ID != lab.AgentID {
		t.Fatalf("the first heartbeat is about %s, not the lab machine", hb.Machine.ID)
	}
}

func TestEventVisible(t *testing.T) {
	limited := auth.Principal{Kind: auth.KindDevice, KeyID: "k", Role: protocol.RoleVaultReader,
		Scopes: []string{protocol.ScopeFleet, protocol.ScopeHistory, protocol.ScopeAlarms, protocol.ScopeVaultBlob},
		Access: vaultReaderPlus(protocol.AccessGrant{Allow: []string{protocol.PermFleetView, protocol.PermHistoryView, protocol.PermAlarmsView},
			Machines: protocol.MachineScope{IDs: []string{"M1"}}})}
	all := auth.Principal{Kind: auth.KindStatic, Scopes: protocol.HubScopes}
	env := func(typ string, payload any) protocol.Envelope {
		e, _ := protocol.NewEnvelope(typ, time.Now(), payload)
		return e
	}
	lt := func(ids ...string) protocol.LoadTestChanged {
		var t protocol.LoadTestChanged
		for _, id := range ids {
			t.Test.Machines = append(t.Test.Machines, protocol.LoadTestMachine{ID: id})
		}
		return t
	}
	for _, c := range []struct {
		name string
		env  protocol.Envelope
		want bool
	}{
		{"heartbeat here", env(protocol.TypeMachineHeartbeat, protocol.MachineHeartbeatEvent{Machine: protocol.Machine{ID: "M1"}}), true},
		{"heartbeat elsewhere", env(protocol.TypeMachineHeartbeat, protocol.MachineHeartbeatEvent{Machine: protocol.Machine{ID: "M2"}}), false},
		{"inventory elsewhere", env(protocol.TypeMachineInventory, protocol.MachineInventoryEvent{MachineID: "M2"}), false},
		{"traffic here", env(protocol.TypeMachineTraffic, protocol.MachineTraffic{MachineID: "M1"}), true},
		{"command result elsewhere", env(protocol.TypeCommandResultEv, protocol.CommandResultEvent{Command: protocol.CommandRecord{MachineID: "M2"}}), false},
		{"command output here", env(protocol.TypeCommandOutputEv, protocol.CommandOutputEvent{MachineID: "M1"}), true},
		{"load test here", env(protocol.TypeLoadTestChanged, lt("M1")), true},
		{"load test partly elsewhere", env(protocol.TypeLoadTestChanged, lt("M1", "M2")), false},
		{"alarm elsewhere", env(protocol.TypeAlarmChanged, protocol.AlarmChange{MachineID: "M2"}), false},
		{"notification about no machine", env(protocol.TypeNotificationPosted, protocol.Notification{ID: "n"}), false},
		{"vault: not about machines", env(protocol.TypeVaultChanged, map[string]int{"version": 2}), true},
	} {
		sc := EventScope(c.env.Type)
		if got := eventVisible(limited, sc, c.env); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
		if !eventVisible(all, sc, c.env) {
			t.Errorf("%s: hidden from the static token", c.name)
		}
	}
	if !eventVisible(limited, "", env(protocol.TypeAdminDevicesChanged, protocol.AdminDevices{})) {
		t.Error("adminDevices.changed hidden")
	}
}
