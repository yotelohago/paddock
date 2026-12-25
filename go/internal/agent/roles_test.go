//go:build !readonly

package agent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

const rolesHub = "hub_roles_test"

func roleAgent(t *testing.T, keys ...protocol.AdminKey) *Agent {
	a := agentTrusting(t, rolesHub, keys...)
	a.Creds.AgentID = "M1"
	a.replay = openReplayCache(a.Paths)
	return a
}

func roleBatch(t *testing.T, k testKey, id, kind string, args any) protocol.Command {
	raw, _ := json.Marshal(args)
	now := time.Now().UTC()
	return protocol.Command{CommandID: id, Batch: k.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: rolesHub,
		Targets: []protocol.Target{{MachineID: "M1", CommandID: id}}, Kind: kind, Args: raw, RunAs: "root", TimeoutSec: 30,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)})}
}

func withRole(k testKey, role string) protocol.AdminKey {
	a := k.admin
	a.Role = role
	return a
}

// SPEC §34.2: the agent checks each command's class against the signer's
// role in the key set it trusts.
func TestVerifyCommandRoles(t *testing.T) {
	owner, admin, op, viewer, vr, legacy := newTestKey(t), newTestKey(t), newTestKey(t), newTestKey(t), newTestKey(t), newTestKey(t)
	a := roleAgent(t, withRole(owner, protocol.RoleOwner), withRole(admin, protocol.RoleAdmin), withRole(op, protocol.RoleOperator),
		withRole(viewer, protocol.RoleViewer), withRole(vr, protocol.RoleVaultReader), legacy.admin)
	restart := map[string]any{"engine": "docker", "action": "restart", "container": "web"}
	cases := []struct {
		k    testKey
		kind string
		args any
		ok   bool
	}{
		{viewer, protocol.KindRefreshInventory, nil, true},
		{viewer, protocol.KindContainer, restart, false},
		{viewer, protocol.KindLockScreen, nil, false},
		{op, protocol.KindContainer, restart, true},
		{op, protocol.KindNoSleep, map[string]any{"enabled": true}, true},
		{op, protocol.KindReboot, map[string]any{"delaySec": 60}, false},
		{op, protocol.KindShell, map[string]any{"script": "uptime"}, false},
		{op, protocol.KindContainer, map[string]any{"engine": "docker", "action": "run", "run": map[string]any{"image": "nginx"}}, false},
		{admin, protocol.KindReboot, map[string]any{"delaySec": 60}, true},
		{admin, protocol.KindShell, map[string]any{"script": "uptime"}, true},
		{vr, protocol.KindRefreshInventory, nil, false},
		{owner, protocol.KindShell, map[string]any{"script": "uptime"}, true},
		{legacy, protocol.KindShell, map[string]any{"script": "uptime"}, true}, // no role = owner
		{op, "aKindFromTheFuture", nil, false},
	}
	for i, c := range cases {
		id := "C" + string(rune('A'+i))
		_, err := a.verifyCommand(roleBatch(t, c.k, id, c.kind, c.args), time.Now().UTC())
		var rj *rejection
		switch {
		case c.ok && err != nil:
			t.Errorf("%d %s: rejected: %v", i, c.kind, err)
		case !c.ok && (!errors.As(err, &rj) || rj.reason != protocol.RejectRole):
			t.Errorf("%d %s: want reason role, got %v", i, c.kind, err)
		}
	}
}

// Old key sets (no roles anywhere) behave exactly as before: every key may
// sign anything, and may sign the next key set.
func TestOldKeySetsUnchanged(t *testing.T) {
	a, b := newTestKey(t), newTestKey(t)
	ag := roleAgent(t, a.admin, b.admin)
	for i, kind := range []string{protocol.KindShell, protocol.KindReboot, protocol.KindInstallSSHKey} {
		if _, err := ag.verifyCommand(roleBatch(t, b, "OLD"+string(rune('A'+i)), kind, map[string]any{"script": "x"}), time.Now().UTC()); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	set := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: 1, Keys: []protocol.AdminKey{a.admin}, IssuedAt: time.Now()}
	if !ag.applyKeySet(b.sign(t, set)) {
		t.Fatal("an old-style key set signed by any key was refused")
	}
}

func TestApplyKeySetRoles(t *testing.T) {
	owner, admin, viewer := newTestKey(t), newTestKey(t), newTestKey(t)
	set := func(v int, keys ...protocol.AdminKey) protocol.KeySetPayload {
		return protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: v, Keys: keys, IssuedAt: time.Now()}
	}
	a := roleAgent(t, owner.admin, withRole(admin, protocol.RoleAdmin), withRole(viewer, protocol.RoleViewer))
	// An admin can't sign a key set, a viewer can't promote itself.
	if a.applyKeySet(admin.sign(t, set(1, owner.admin, withRole(admin, protocol.RoleOwner), withRole(viewer, protocol.RoleViewer)))) {
		t.Fatal("an admin signed a key set")
	}
	if a.applyKeySet(viewer.sign(t, set(1, owner.admin, withRole(admin, protocol.RoleAdmin), withRole(viewer, protocol.RoleOwner)))) {
		t.Fatal("a viewer promoted itself")
	}
	// The last owner can't be demoted.
	if a.applyKeySet(owner.sign(t, set(1, withRole(owner, protocol.RoleAdmin), withRole(admin, protocol.RoleAdmin), withRole(viewer, protocol.RoleViewer)))) {
		t.Fatal("the last owner was demoted")
	}
	// A non-owner can leave.
	if !a.applyKeySet(viewer.sign(t, set(1, owner.admin, withRole(admin, protocol.RoleAdmin)))) {
		t.Fatal("a viewer couldn't remove itself")
	}
	// The owner can.
	if !a.applyKeySet(owner.sign(t, set(2, owner.admin, withRole(admin, protocol.RoleOperator)))) {
		t.Fatal("the owner couldn't change a role")
	}
	if r, _ := protocol.KeyRole(a.trust.AdminKeys, admin.admin.KeyID); r != protocol.RoleOperator {
		t.Fatalf("role after: %s", r)
	}
	saved, _ := LoadTrust(a.Paths)
	if r, _ := protocol.KeyRole(saved.AdminKeys, admin.admin.KeyID); r != protocol.RoleOperator {
		t.Fatalf("role not persisted: %s", r)
	}
}

func TestCancelNeedsTheCommandsClass(t *testing.T) {
	op, admin := newTestKey(t), newTestKey(t)
	trust := Trust{AdminKeys: []protocol.AdminKey{withRole(op, protocol.RoleOperator), withRole(admin, protocol.RoleAdmin)}}
	r := &runner{running: map[string]*job{"C1": {kind: "reboot", cancel: func() {}}}}
	as := func(k testKey) func(string, json.RawMessage) error {
		return func(kind string, args json.RawMessage) error {
			return checkSigner(trust, k.admin.KeyID, kind, args, "A1")
		}
	}
	if found, ok := r.cancel("C1", as(op)); !found || ok {
		t.Fatal("an operator cancelled a reboot")
	}
	if found, ok := r.cancel("C1", as(admin)); !found || !ok {
		t.Fatal("an admin couldn't cancel a reboot")
	}
}

// Args whose "action" Go could read two ways (a case variant, or the key
// twice) classify as shell, so an operator can't sign them, and the runner
// refuses them even from a key allowed to run shell: classification and
// dispatch never disagree about what runs.
func TestAmbiguousActionRefused(t *testing.T) {
	op, admin := newTestKey(t), newTestKey(t)
	a := roleAgent(t, withRole(op, protocol.RoleOperator), withRole(admin, protocol.RoleAdmin))
	ambiguous := map[string]any{"vm": "default", "action": "stop", "Action": "start"}
	_, err := a.verifyCommand(roleBatch(t, op, "CA", protocol.KindLimaCtl, ambiguous), time.Now().UTC())
	var rj *rejection
	if !errors.As(err, &rj) || rj.reason != protocol.RejectRole {
		t.Fatalf("operator, ambiguous limaCtl: %v", err)
	}
	r := newRunner(a)
	for i, c := range []struct {
		kind string
		args string
	}{
		{protocol.KindLimaCtl, `{"vm":"default","action":"stop","Action":"start"}`},
		{protocol.KindLimaCtl, `{"vm":"default","action":"start","action":"stop"}`},
		{protocol.KindContainer, `{"engine":"docker","action":"kill","ACTION":"start","container":"web"}`},
	} {
		v, err := a.verifyCommand(roleBatch(t, admin, "CB"+string(rune('A'+i)), c.kind, json.RawMessage(c.args)), time.Now().UTC())
		if err != nil {
			t.Fatalf("%d: admin may sign shell-class commands: %v", i, err)
		}
		if res := r.exec(t.Context(), v); res.status != protocol.CmdFailed || !strings.Contains(res.err, "args.action") {
			t.Errorf("%d %s: ran or failed differently: %+v", i, c.args, res)
		}
	}
}
