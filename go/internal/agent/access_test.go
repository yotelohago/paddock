//go:build !readonly

package agent

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func withAccess(k testKey, role string, grants ...protocol.AccessGrant) protocol.AdminKey {
	a := withRole(k, role)
	a.Access = grants
	return a
}

func grant(m protocol.MachineScope, perms ...string) protocol.AccessGrant {
	return protocol.AccessGrant{Allow: perms, Machines: m}
}

var viewerFloor = []string{protocol.PermFleetView, protocol.PermHistoryView, protocol.PermActivityView, protocol.PermAlarmsView, protocol.PermCmdRefresh}

// SPEC §34.4: a key with access runs a command only where a grant of the
// kind's permission covers this machine's own agent id; a key without
// access behaves exactly as before (its role's classes).
func TestVerifyCommandAccess(t *testing.T) {
	owner, lab, plain := newTestKey(t), newTestKey(t), newTestKey(t)
	labKey := withAccess(lab, protocol.RoleViewer, grant(protocol.AllMachines, viewerFloor...),
		grant(protocol.MachineScope{Groups: []string{"lab"}}, protocol.PermCmdPower, protocol.PermCmdServicesStart),
		grant(protocol.MachineScope{IDs: []string{"M2"}}, protocol.PermCmdShell))
	a := roleAgent(t, withRole(owner, protocol.RoleOwner), labKey, withRole(plain, protocol.RoleViewer))
	a.trust.Groups = []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{"M1", "M3"}}}
	restart := map[string]any{"engine": "docker", "action": "restart", "container": "web"}
	stop := map[string]any{"engine": "docker", "action": "stop", "container": "web"}
	cases := []struct {
		name   string
		k      testKey
		kind   string
		args   any
		reason string // "" allowed
	}{
		{"granted through the group", lab, protocol.KindReboot, map[string]any{"delaySec": 60}, ""},
		{"a granted action", lab, protocol.KindContainer, restart, ""},
		{"an action not granted", lab, protocol.KindContainer, stop, protocol.RejectAccess},
		{"the floor still applies", lab, protocol.KindRefreshInventory, nil, ""},
		{"shell granted elsewhere only", lab, protocol.KindShell, map[string]any{"script": "uptime"}, protocol.RejectAccess},
		{"an unknown kind needs cmd.shell", lab, "aKindFromTheFuture", nil, protocol.RejectAccess},
		{"no access: the role as before", plain, protocol.KindReboot, nil, protocol.RejectRole},
		{"no access: the role allows", plain, protocol.KindRefreshInventory, nil, ""},
		{"an owner without access", owner, protocol.KindShell, map[string]any{"script": "uptime"}, ""},
	}
	for i, c := range cases {
		_, err := a.verifyCommand(roleBatch(t, c.k, "AC"+string(rune('A'+i)), c.kind, c.args), time.Now().UTC())
		var rj *rejection
		switch {
		case c.reason == "" && err != nil:
			t.Errorf("%s: rejected: %v", c.name, err)
		case c.reason != "" && (!errors.As(err, &rj) || rj.reason != c.reason):
			t.Errorf("%s: want reason %s, got %v", c.name, c.reason, err)
		}
	}
	// The same key on another machine: the group doesn't cover it, the ids do.
	a.Creds.AgentID = "M2"
	if _, err := a.verifyCommand(roleBatchOn(t, lab, "AC-M2-1", "M2", protocol.KindReboot, nil), time.Now().UTC()); err == nil {
		t.Error("a reboot on a machine outside the group")
	}
	if _, err := a.verifyCommand(roleBatchOn(t, lab, "AC-M2-2", "M2", protocol.KindShell, map[string]any{"script": "uptime"}), time.Now().UTC()); err != nil {
		t.Errorf("shell granted on M2: %v", err)
	}
}

func roleBatchOn(t *testing.T, k testKey, id, machine, kind string, args any) protocol.Command {
	raw, _ := json.Marshal(args)
	now := time.Now().UTC()
	return protocol.Command{CommandID: id, Batch: k.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: rolesHub,
		Targets: []protocol.Target{{MachineID: machine, CommandID: id}}, Kind: kind, Args: raw, RunAs: "root", TimeoutSec: 30,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)})}
}

// A cancel needs the right to run the command it cancels, on this machine.
func TestCancelNeedsAccess(t *testing.T) {
	lab, other := newTestKey(t), newTestKey(t)
	trust := Trust{AdminKeys: []protocol.AdminKey{
		withAccess(lab, protocol.RoleViewer, grant(protocol.AllMachines, viewerFloor...), grant(protocol.MachineScope{IDs: []string{"M1"}}, protocol.PermCmdPower)),
		withAccess(other, protocol.RoleViewer, grant(protocol.AllMachines, viewerFloor...), grant(protocol.MachineScope{IDs: []string{"M9"}}, protocol.PermCmdPower)),
	}}
	r := &runner{running: map[string]*job{"C1": {kind: protocol.KindReboot, cancel: func() {}}}}
	as := func(k testKey) func(string, json.RawMessage) error {
		return func(kind string, args json.RawMessage) error {
			return checkSigner(trust, k.admin.KeyID, kind, args, "M1")
		}
	}
	if found, ok := r.cancel("C1", as(other)); !found || ok {
		t.Fatal("cancelled with power granted on another machine only")
	}
	if found, ok := r.cancel("C1", as(lab)); !found || !ok {
		t.Fatal("couldn't cancel with power granted here")
	}
}

// Secrets need cmd.secrets on this machine and vault.read.
func TestSecretDeliveryAccess(t *testing.T) {
	cases := []struct {
		name string
		key  protocol.AdminKey
		ok   bool
	}{
		{"an admin without access", protocol.AdminKey{KeyID: "k", Role: protocol.RoleAdmin}, true},
		{"an operator without access", protocol.AdminKey{KeyID: "k", Role: protocol.RoleOperator}, false},
		{"secrets here, vault through the role", protocol.AdminKey{KeyID: "k", Role: protocol.RoleVaultReader, Access: []protocol.AccessGrant{
			{Allow: protocol.Preset(protocol.RoleVaultReader)[0].Allow, Machines: protocol.AllMachines},
			grant(protocol.MachineScope{IDs: []string{"M1"}}, protocol.PermCmdSecrets)}}, true},
		{"secrets elsewhere", protocol.AdminKey{KeyID: "k", Role: protocol.RoleVaultReader, Access: []protocol.AccessGrant{
			{Allow: protocol.Preset(protocol.RoleVaultReader)[0].Allow, Machines: protocol.AllMachines},
			grant(protocol.MachineScope{IDs: []string{"M2"}}, protocol.PermCmdSecrets)}}, false},
		{"secrets without the vault", protocol.AdminKey{KeyID: "k", Role: protocol.RoleViewer, Access: []protocol.AccessGrant{
			grant(protocol.AllMachines, append(viewerFloor, protocol.PermCmdSecrets)...)}}, false},
	}
	for _, c := range cases {
		k, _ := protocol.AccessOf([]protocol.AdminKey{c.key}, nil, "k")
		if got := allowedSecret(k, "M1"); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestApplyKeySetAccess(t *testing.T) {
	owner, viewer, leaver := newTestKey(t), newTestKey(t), newTestKey(t)
	groups := []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{"M1"}}}
	set := func(v int, groups []protocol.AccessGroup, keys ...protocol.AdminKey) protocol.KeySetPayload {
		return protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: v, Keys: keys, Groups: groups, IssuedAt: time.Now()}
	}
	custom := withAccess(viewer, protocol.RoleViewer, grant(protocol.AllMachines, viewerFloor...),
		grant(protocol.MachineScope{Groups: []string{"lab"}}, protocol.PermCmdPower))
	a := roleAgent(t, withRole(owner, protocol.RoleOwner), withRole(viewer, protocol.RoleViewer), withRole(leaver, protocol.RoleViewer))

	// Refused: a role its access doesn't contain, an unknown group, a viewer granting itself power.
	tooBig := withAccess(viewer, protocol.RoleOperator, grant(protocol.AllMachines, viewerFloor...))
	if a.applyKeySet(owner.sign(t, set(1, groups, withRole(owner, protocol.RoleOwner), tooBig, withRole(leaver, protocol.RoleViewer)))) {
		t.Fatal("a role beyond its key's access")
	}
	if a.applyKeySet(owner.sign(t, set(1, nil, withRole(owner, protocol.RoleOwner), custom, withRole(leaver, protocol.RoleViewer)))) {
		t.Fatal("a grant on an unknown group")
	}
	if a.applyKeySet(viewer.sign(t, set(1, groups, withRole(owner, protocol.RoleOwner), custom, withRole(leaver, protocol.RoleViewer)))) {
		t.Fatal("a viewer granted itself power")
	}
	// The owner can; the groups are trusted with the keys and persisted.
	if !a.applyKeySet(owner.sign(t, set(1, groups, withRole(owner, protocol.RoleOwner), custom, withRole(leaver, protocol.RoleViewer)))) {
		t.Fatal("the owner couldn't grant access")
	}
	if len(a.trust.Groups) != 1 || a.trust.Groups[0].ID != "lab" {
		t.Fatalf("groups after: %+v", a.trust.Groups)
	}
	saved, _ := LoadTrust(a.Paths)
	if len(saved.Groups) != 1 || len(saved.AdminKeys) != 3 || saved.AdminKeys[1].Access == nil {
		t.Fatalf("not persisted: %+v", saved)
	}
	if _, err := a.verifyCommand(roleBatch(t, viewer, "AK1", protocol.KindReboot, nil), time.Now().UTC()); err != nil {
		t.Fatalf("granted reboot: %v", err)
	}
	// A device leaving may not take the groups or anyone's access with it.
	if a.applyKeySet(leaver.sign(t, set(2, nil, withRole(owner, protocol.RoleOwner), custom))) {
		t.Fatal("a leaving viewer dropped the groups")
	}
	if a.applyKeySet(leaver.sign(t, set(2, groups, withRole(owner, protocol.RoleOwner), withRole(viewer, protocol.RoleViewer)))) {
		t.Fatal("a leaving viewer dropped another key's access")
	}
	if !a.applyKeySet(leaver.sign(t, set(2, groups, withRole(owner, protocol.RoleOwner), custom))) {
		t.Fatal("a viewer couldn't leave")
	}
}

// PinTrust takes access and groups only from a signed set that keeps the
// rules; anything else leaves the keys unverified.
func TestPinTrustAccess(t *testing.T) {
	owner, viewer := newTestKey(t), newTestKey(t)
	groups := []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{"M1"}}}
	custom := withAccess(viewer, protocol.RoleViewer, grant(protocol.AllMachines, viewerFloor...),
		grant(protocol.MachineScope{Groups: []string{"lab"}}, protocol.PermCmdPower))
	signed := func(g []protocol.AccessGroup, keys ...protocol.AdminKey) *protocol.Signed {
		s := owner.sign(t, protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: 3, Keys: keys, Groups: g, IssuedAt: time.Now()})
		return &s
	}
	// The hub's unsigned access is never used.
	offered := []protocol.AdminKey{owner.admin, custom}
	tr, err := PinTrust(rolesHub, offered, []string{owner.admin.KeyID}, signed(groups, owner.admin, custom), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Groups) != 1 || len(tr.AdminKeys) != 2 || tr.AdminKeys[1].Access == nil {
		t.Fatalf("signed access not trusted: %+v", tr)
	}
	tr, err = PinTrust(rolesHub, offered, []string{owner.admin.KeyID}, signed(nil, owner.admin, custom), 0)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Groups != nil || tr.AdminKeys[0].Role != RoleUnverified {
		t.Fatalf("a set with an unknown group was trusted: %+v", tr)
	}
	tr, _ = PinTrust(rolesHub, offered, []string{owner.admin.KeyID}, nil, 2)
	for _, k := range tr.AdminKeys {
		if k.Access != nil || k.Role != RoleUnverified {
			t.Fatalf("unsigned access kept: %+v", k)
		}
	}
}

// The role none (SPEC §34.4): an agent that knows it applies it and the
// key's access, nothing more: commands where a grant covers this machine,
// no class of its own, no machine secrets; without access, nothing at all.
func TestRoleNone(t *testing.T) {
	owner, limited, bare := newTestKey(t), newTestKey(t), newTestKey(t)
	groups := []protocol.AccessGroup{{ID: "lab", Name: "Lab", Machines: []string{"M1"}}}
	limitedKey := withAccess(limited, protocol.RoleNone, grant(protocol.MachineScope{Groups: []string{"lab"}}, protocol.PermCmdRefresh, protocol.PermCmdPower))
	a := roleAgent(t, withRole(owner, protocol.RoleOwner), withRole(limited, protocol.RoleViewer), withRole(bare, protocol.RoleViewer))
	set := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: 1, Groups: groups, IssuedAt: time.Now(),
		Keys: []protocol.AdminKey{withRole(owner, protocol.RoleOwner), limitedKey, withRole(bare, protocol.RoleNone)}}
	if !a.applyKeySet(owner.sign(t, set)) {
		t.Fatal("a set with the role none was refused")
	}
	cases := []struct {
		name   string
		k      testKey
		kind   string
		args   any
		reason string
	}{
		{"granted here through the group", limited, protocol.KindReboot, map[string]any{"delaySec": 60}, ""},
		{"a granted refresh", limited, protocol.KindRefreshInventory, nil, ""},
		{"no kind its grants don't name", limited, protocol.KindLockScreen, nil, protocol.RejectAccess},
		{"no shell", limited, protocol.KindShell, map[string]any{"script": "uptime"}, protocol.RejectAccess},
		{"without access: not even a refresh", bare, protocol.KindRefreshInventory, nil, protocol.RejectRole},
		{"without access: nothing", bare, protocol.KindReboot, nil, protocol.RejectRole},
	}
	for i, c := range cases {
		_, err := a.verifyCommand(roleBatch(t, c.k, "NC"+string(rune('A'+i)), c.kind, c.args), time.Now().UTC())
		var rj *rejection
		switch {
		case c.reason == "" && err != nil:
			t.Errorf("%s: rejected: %v", c.name, err)
		case c.reason != "" && (!errors.As(err, &rj) || rj.reason != c.reason):
			t.Errorf("%s: want reason %s, got %v", c.name, c.reason, err)
		}
	}
	for _, id := range []string{limited.admin.KeyID, bare.admin.KeyID} {
		k, _ := protocol.AccessOf(a.trust.AdminKeys, a.trust.Groups, id)
		if allowedSecret(k, "M1") {
			t.Errorf("%s places machine secrets", id[:8])
		}
	}
	// On a machine outside the group the limited key has nothing either.
	a.Creds.AgentID = "M2"
	if _, err := a.verifyCommand(roleBatchOn(t, limited, "NC-M2", "M2", protocol.KindRefreshInventory, nil), time.Now().UTC()); err == nil {
		t.Error("a refresh outside the group")
	}
	// A none key may leave, and can't sign anything else.
	if a.applyKeySet(bare.sign(t, protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: 2, Groups: groups, IssuedAt: time.Now(),
		Keys: []protocol.AdminKey{withRole(owner, protocol.RoleOwner), withRole(limited, protocol.RoleNone), withRole(bare, protocol.RoleNone)}})) {
		t.Fatal("a none key changed another key's access")
	}
	if !a.applyKeySet(bare.sign(t, protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: 2, Groups: groups, IssuedAt: time.Now(),
		Keys: []protocol.AdminKey{withRole(owner, protocol.RoleOwner), limitedKey}})) {
		t.Fatal("a none key couldn't leave")
	}
}
