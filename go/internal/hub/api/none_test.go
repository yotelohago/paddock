package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// setCapabilities stores an inventory whose agentInstall reports caps, as
// the machine's agent would.
func (h *harness) setCapabilities(t *testing.T, machineID string, caps ...string) {
	t.Helper()
	inv, _ := json.Marshal(protocol.Inventory{AgentInstall: &protocol.AgentInstall{Kind: protocol.InstallTarball, Capabilities: caps, Updatable: true}})
	if err := h.st.SetInventory(context.Background(), machineID, h.clock.Now(), inv); err != nil {
		t.Fatal(err)
	}
}

// SPEC §34.4, role none: the hub refuses (409, naming the machines) a set
// that gives a key none while any enrolled agent doesn't enforce access (a
// machine never seen with capabilities counts as too old); with every agent
// new enough, none gets exactly its access, and without access nothing but
// what a token needs to exist.
func TestRoleNoneOnTheHub(t *testing.T) {
	h := newHarness(t)
	srv := httptest.NewServer(h.api.Routes())
	defer srv.Close()

	owner, phone, bare := newSigner(t), newSigner(t), newSigner(t)
	prOwner := h.pair(t, owner, "Alex's Mac")
	prPhone, prBare := h.pair(t, phone, "Alex's iPhone"), h.pair(t, bare, "Alex's iPad")
	lab, web := enrollMachine(t, h, "HW-LAB"), enrollMachine(t, h, "HW-WEB")
	groups := []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{lab.AgentID}}}
	phoneAccess := []protocol.AccessGrant{onGroup("lab", protocol.PermFleetView, protocol.PermHistoryView, protocol.PermCmdPower)}
	members := []keyAccess{{owner, "", nil}, {phone, protocol.RoleNone, phoneAccess}, {bare, protocol.RoleNone, nil}}

	// The lab machine's agent knows none; the web machine never reported its capabilities.
	h.setCapabilities(t, lab.AgentID, protocol.KindUpdateAgent, protocol.CapabilityRoles, protocol.CapabilityAccess)
	c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, members...)
	if c != 409 || !strings.HasPrefix(body, `{"error":"`+NoneNeedsAgentsPrefix) || !strings.Contains(body, "HW-WEB") || strings.Contains(body, "HW-LAB") {
		t.Fatalf("none while a machine never reported capabilities: %d %s", c, body)
	}
	// An agent that enforces roles but not access doesn't know none either.
	h.setCapabilities(t, web.AgentID, protocol.KindUpdateAgent, protocol.CapabilityRoles)
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, members...); c != 409 || !strings.Contains(body, "HW-WEB") {
		t.Fatalf("none while an agent is too old: %d %s", c, body)
	}
	// Nothing was stored: the devices still wait.
	var info protocol.HubInfo
	if h.do("GET", "/api/v1/hub", prPhone.AdminToken, nil, &info); info.Status != "pending" {
		t.Fatalf("a refused set approved the device: %+v", info)
	}
	// Other roles aren't refused: the guard is only about none.
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, keyAccess{owner, "", nil}, keyAccess{phone, protocol.RoleViewer, nil}); c != 200 {
		t.Fatalf("a viewer while an agent is too old: %d %s", c, body)
	}

	h.setCapabilities(t, web.AgentID, protocol.KindUpdateAgent, protocol.CapabilityRoles, protocol.CapabilityAccess)
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, members...); c != 200 {
		t.Fatalf("none with every agent new enough: %d %s", c, body)
	}

	// None with access: exactly its grants.
	h.do("GET", "/api/v1/hub", prPhone.AdminToken, nil, &info)
	if info.Status != "approved" || info.Role != protocol.RoleNone || strings.Join(info.Scopes, ",") != "fleet,history" {
		t.Fatalf("phone: %+v", info)
	}
	var ms []protocol.Machine
	if h.do("GET", "/api/v1/machines", prPhone.AdminToken, nil, &ms); len(ms) != 1 || ms[0].ID != lab.AgentID {
		t.Fatalf("phone's fleet: %+v", ms)
	}
	for _, c := range []struct {
		path string
		want int
	}{
		{"/api/v1/machines/" + lab.AgentID, 200},
		{"/api/v1/machines/" + web.AgentID, 404},
		{"/api/v1/alarms", 403},
		{"/api/v1/vault", 403},
		{"/api/v1/audit", 403},
		{"/api/v1/mcp-tokens", 403},
	} {
		if got := h.do("GET", c.path, prPhone.AdminToken, nil, nil); got != c.want {
			t.Errorf("phone: GET %s: %d, want %d", c.path, got, c.want)
		}
	}

	// None without access: nothing but its own standing, the admin list and
	// the key sets it verifies roles from.
	h.do("GET", "/api/v1/hub", prBare.AdminToken, nil, &info)
	if info.Status != "approved" || info.Role != protocol.RoleNone || len(info.Scopes) != 0 {
		t.Fatalf("bare: %+v", info)
	}
	for _, c := range []struct {
		path string
		want int
	}{
		{"/api/v1/admin-devices", 200},
		{"/api/v1/admin-devices/keysets", 200},
		{"/api/v1/admin-keys", 200},
		{"/api/v1/machines", 403},
		{"/api/v1/machines/" + lab.AgentID, 403},
		{"/api/v1/alarms", 403},
		{"/api/v1/alarm-events", 403},
		{"/api/v1/commands", 403},
		{"/api/v1/software", 403},
		{"/api/v1/notifications", 403},
		{"/api/v1/proposals", 403},
		{"/api/v1/loadtests", 403},
		{"/api/v1/vault", 403},
		{"/api/v1/audit", 403},
		{"/api/v1/settings", 403},
		{"/api/v1/secrets", 403},
		{"/api/v1/mcp-tokens", 403},
		{"/api/v1/aws", 403},
	} {
		if got := h.do("GET", c.path, prBare.AdminToken, nil, nil); got != c.want {
			t.Errorf("bare: GET %s: %d, want %d", c.path, got, c.want)
		}
	}
	now := h.clock.Now()
	reboot := func(s *testSigner, id, machine string) protocol.CommandsRequest {
		p := protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: testHubID, Kind: protocol.KindReboot,
			Args: json.RawMessage(`{}`), RunAs: "root", TimeoutSec: 60, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
			Targets: []protocol.Target{{MachineID: machine, CommandID: id + "-a"}}}
		return protocol.CommandsRequest{Batch: s.sign(t, p), QueueIfOffline: true}
	}
	if c := h.do("POST", "/api/v1/commands", prBare.AdminToken, reboot(bare, "N1", lab.AgentID), nil); c != 403 {
		t.Errorf("bare reboots: %d", c)
	}
	if c := h.do("POST", "/api/v1/commands", prPhone.AdminToken, reboot(phone, "N2", lab.AgentID), nil); c != 201 {
		t.Errorf("phone reboots the lab machine: %d", c)
	}
	if c := h.do("POST", "/api/v1/commands", prPhone.AdminToken, reboot(phone, "N3", web.AgentID), nil); c != 403 {
		t.Errorf("phone reboots the web machine: %d", c)
	}

	// An old agent enrolled after none was given: a set that keeps the none
	// keys as they are gives nothing new and is accepted (removing a device
	// must keep working); giving none to another key is refused again.
	old := enrollMachine(t, h, "HW-OLD")
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, keyAccess{owner, "", nil}, keyAccess{phone, protocol.RoleNone, phoneAccess}); c != 200 {
		t.Fatalf("removing a device while an old agent is enrolled: %d %s", c, body)
	}
	viewer := newSigner(t)
	h.pair(t, viewer, "Lab PC")
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, keyAccess{owner, "", nil}, keyAccess{phone, protocol.RoleNone, phoneAccess},
		keyAccess{viewer, protocol.RoleNone, nil}); c != 409 || !strings.Contains(body, "HW-OLD") {
		t.Fatalf("approving with none while an old agent is enrolled: %d %s", c, body)
	}
	h.setCapabilities(t, old.AgentID, protocol.CapabilityRoles, protocol.CapabilityAccess)
	if c, body := h.signedSet(t, owner, prOwner.AdminToken, groups, keyAccess{owner, "", nil}, keyAccess{phone, protocol.RoleNone, phoneAccess},
		keyAccess{viewer, protocol.RoleNone, nil}); c != 200 {
		t.Fatalf("approving with none once the agent is updated: %d %s", c, body)
	}
}

// The 409's machines: display name, else host name, sorted without case.
func TestAgentsWithoutAccess(t *testing.T) {
	h := newHarness(t)
	a, c := enrollMachine(t, h, "hw-b"), enrollMachine(t, h, "hw-c")
	enrollMachine(t, h, "HW-A")
	h.setCapabilities(t, c.AgentID, protocol.CapabilityAccess)
	ctx := context.Background()
	if _, err := h.st.UpdateMachine(ctx, a.AgentID, func(m *store.Machine) error { m.DisplayName = "Zed"; return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := h.api.agentsWithoutAccess(ctx)
	if err != nil || strings.Join(got, "|") != "HW-A|Zed" {
		t.Fatalf("%v %v", got, err)
	}
	if NoneNeedsAgentsMessage(got) != "agents too old for the role none: update the agent on: HW-A, Zed" {
		t.Fatal(NoneNeedsAgentsMessage(got))
	}
}
