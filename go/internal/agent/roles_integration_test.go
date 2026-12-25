//go:build !readonly

package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// roleDevice is a paired admin device (a software key stands in for the
// Secure Enclave).
type roleDevice struct {
	key   *ecdsa.PrivateKey
	admin protocol.AdminKey
	token string
}

func (d roleDevice) sign(t *testing.T, v any) protocol.Signed {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, d.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Signed{Payload: base64.StdEncoding.EncodeToString(b), KeyID: d.admin.KeyID, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func (d roleDevice) as(role string) protocol.AdminKey { k := d.admin; k.Role = role; return k }

func hubGet(t *testing.T, addr, token, path string, out any) int {
	req, _ := http.NewRequest("GET", "https://"+addr+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := hubClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

// SPEC §34.2 end to end, with an in-process hub and agent: roles live in the
// signed key set; the agent enforces commands even when the hub is lying
// about roles; the hub enforces its read scopes and the key set rules.
func TestRolesEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	stop := startHub(t, addr, db)
	defer stop()
	hub := "https://" + addr

	pairDevice := func(name string) roleDevice {
		st, err := store.OpenSQLite(context.Background(), db)
		if err != nil {
			t.Fatal(err)
		}
		code, rec := auth.NewPairingCode(hubFingerprint)
		rec.CreatedAt = time.Now().UTC()
		st.CreatePairingCode(context.Background(), rec, rec.CreatedAt.Add(time.Minute), "")
		st.Close()
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		raw := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
		var pr protocol.PairResponse
		if c := post(t, hub+"/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: base64.StdEncoding.EncodeToString(raw), DeviceName: name}, &pr); c != 201 {
			t.Fatalf("pair %s: %d", name, c)
		}
		return roleDevice{key: key, admin: protocol.AdminKey{KeyID: signing.KeyID(raw), PublicKey: base64.StdEncoding.EncodeToString(raw)}, token: pr.AdminToken}
	}
	owner := pairDevice("Alex's Mac")
	admin, operator, viewer, leaver := pairDevice("Alex's MacBook"), pairDevice("Alex's iPad"), pairDevice("Alex's iPhone"), pairDevice("Lab PC")
	var hubID string
	var info map[string]any
	hubGet(t, addr, owner.token, "/api/v1/hub", &info)
	hubID, _ = info["hubId"].(string)

	version := 0
	keySet := func(keys ...protocol.AdminKey) protocol.KeySetPayload {
		return protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: hubID, Version: version + 1, Keys: keys, IssuedAt: time.Now().UTC()}
	}
	postSet := func(signer roleDevice, keys ...protocol.AdminKey) int {
		c := post(t, hub+"/api/v1/admin-devices/keyset", signer.token, signer.sign(t, keySet(keys...)), nil)
		if c == 200 {
			version++
		}
		return c
	}
	// A pending device has no scopes: it sees no fleet.
	if c := hubGet(t, addr, viewer.token, "/api/v1/machines", nil); c != 403 {
		t.Fatalf("pending device reads the fleet: %d", c)
	}
	full := []protocol.AdminKey{owner.admin, admin.as(protocol.RoleAdmin), operator.as(protocol.RoleOperator),
		viewer.as(protocol.RoleViewer), leaver.as(protocol.RoleViewer)}
	if c := postSet(owner, full...); c != 200 {
		t.Fatalf("owner approves everyone with roles: %d", c)
	}

	// Enroll, pinning the owner only (what the app's one-liner should do):
	// the agent learns the other keys and their roles from the signed set.
	var et protocol.EnrollmentTokenResponse
	if c := post(t, hub+"/api/v1/enrollment-tokens", viewer.token, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, nil); c != 403 {
		t.Fatalf("a viewer creates an enrollment token: %d", c)
	}
	post(t, hub+"/api/v1/enrollment-tokens", owner.token, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	creds, err := agent.Enroll(context.Background(), paths, pinnedConfig(), hub, et.Token, []string{owner.admin.KeyID}, &fakePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	a, err := agent.New(cfg, paths, &fakePlatform{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var powered atomic.Int32 // never a real reboot in tests
	a.Hooks.PowerAction = func(context.Context, string) error { powered.Add(1); return nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	// Enrollment already pinned the signed set (it verifies against the
	// owner's key); wait for the agent to be online too.
	waitFor(t, 10*time.Second, func() bool {
		tr, _ := agent.LoadTrust(paths)
		var d protocol.MachineDetail
		hubGet(t, addr, owner.token, "/api/v1/machines/"+creds.AgentID, &d)
		return tr.KeySetVersion == 1 && len(tr.AdminKeys) == 5 && d.Machine.Status == "online"
	})

	u, _ := user.Current()
	n := 0
	batch := func(d roleDevice, kind string, args any) (string, protocol.Signed) {
		n++
		id := "C-ROLE-" + string(rune('A'+n))
		raw, _ := json.Marshal(args)
		now := time.Now().UTC()
		return id, d.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: hubID,
			Targets: []protocol.Target{{MachineID: creds.AgentID, CommandID: id}}, Kind: kind, Args: raw, RunAs: e2eRunAs(u.Username),
			TimeoutSec: 30, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)})
	}
	send := func(d roleDevice, kind string, args any) (string, int) {
		id, b := batch(d, kind, args)
		return id, post(t, hub+"/api/v1/commands", d.token, protocol.CommandsRequest{Batch: b}, nil)
	}
	finished := func(id string) protocol.CommandDetail {
		var cd protocol.CommandDetail
		waitFor(t, 15*time.Second, func() bool {
			hubGet(t, addr, owner.token, "/api/v1/commands/"+id, &cd)
			s := cd.Command.Status
			return s != "" && s != "queued" && s != "sent" && s != "running"
		})
		return cd
	}
	// "Restart": a container restart, an action (on an engine that doesn't
	// exist, so nothing on this machine is touched).
	restart := map[string]any{"engine": "podman@paddock-roles-test", "action": "restart", "container": "web"}
	reboot := map[string]any{"delaySec": 3600}

	// The hub refuses early what the agent would reject.
	if _, c := send(viewer, protocol.KindContainer, restart); c != 403 {
		t.Fatalf("hub: a viewer's restart: %d", c)
	}
	if _, c := send(operator, protocol.KindReboot, reboot); c != 403 {
		t.Fatalf("hub: an operator's reboot: %d", c)
	}
	// An operator can restart.
	id, c := send(operator, protocol.KindContainer, restart)
	if c != 201 {
		t.Fatalf("an operator's restart: %d", c)
	}
	if cd := finished(id); cd.Command.Status == protocol.CmdRejected || cd.Command.AcceptedAt == nil {
		t.Fatalf("the agent refused an operator's restart: %+v", cd.Command)
	}

	// The agent is the gate: a hub that lies about roles (its database
	// says the viewer and the operator are owners) still can't grant power.
	tamper := func(role string, keyIDs ...string) {
		raw, err := sql.Open("sqlite", "file:"+db+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		for _, k := range keyIDs {
			if _, err := raw.Exec(`UPDATE admin_keys SET role = ? WHERE key_id = ?`, role, k); err != nil {
				t.Fatal(err)
			}
		}
	}
	tamper(protocol.RoleOwner, viewer.admin.KeyID, operator.admin.KeyID)
	for _, tc := range []struct {
		d    roleDevice
		kind string
		args any
	}{
		{viewer, protocol.KindContainer, restart},
		{operator, protocol.KindReboot, reboot},
		{operator, protocol.KindShell, e2eScriptArgs()},
	} {
		id, c := send(tc.d, tc.kind, tc.args)
		if c != 201 {
			t.Fatalf("tampered hub didn't relay %s: %d", tc.kind, c)
		}
		cd := finished(id)
		if cd.Command.Status != protocol.CmdRejected || cd.Command.Error == nil || !strings.Contains(*cd.Command.Error, "role") {
			t.Fatalf("agent: %s by %s: %+v", tc.kind, tc.d.admin.KeyID[:8], cd.Command)
		}
	}
	tamper(protocol.RoleViewer, viewer.admin.KeyID)
	tamper(protocol.RoleOperator, operator.admin.KeyID)
	if powered.Load() != 0 {
		t.Fatal("a power action ran")
	}

	// Hub reads: a viewer token can't read the vault blob; a vault reader can't read the fleet.
	if c := hubGet(t, addr, viewer.token, "/api/v1/vault", nil); c != 403 {
		t.Fatalf("a viewer reads the vault blob: %d", c)
	}
	if c := hubGet(t, addr, viewer.token, "/api/v1/machines", nil); c != 200 {
		t.Fatalf("a viewer reads the fleet: %d", c)
	}
	var d protocol.AdminDevices
	hubGet(t, addr, viewer.token, "/api/v1/admin-devices", &d)
	for _, dev := range d.Devices {
		if dev.KeyID == viewer.admin.KeyID && dev.Role != protocol.RoleViewer {
			t.Fatalf("reported role %q", dev.Role)
		}
	}
	if d.KeySet == nil {
		t.Fatal("no signed key set to verify roles with")
	}
	hubGet(t, addr, viewer.token, "/api/v1/hub", &info)
	if info["role"] != protocol.RoleViewer {
		t.Fatalf("hub info role %v", info["role"])
	}
	// The agent reports that it enforces roles.
	var md protocol.MachineDetail
	waitFor(t, 10*time.Second, func() bool {
		hubGet(t, addr, owner.token, "/api/v1/machines/"+creds.AgentID, &md)
		return md.Inventory != nil && md.Inventory.AgentInstall != nil
	})
	if caps := md.Inventory.AgentInstall.Capabilities; !slices.Contains(caps, protocol.CapabilityRoles) || !slices.Contains(caps, protocol.CapabilityAccess) {
		t.Fatalf("capabilities %v", md.Inventory.AgentInstall.Capabilities)
	}

	// Key sets: an admin can't sign one; the last owner can't be demoted;
	// an owner can change roles; a non-owner can leave.
	if c := postSet(admin, owner.admin, admin.as(protocol.RoleOwner), operator.as(protocol.RoleOperator), viewer.as(protocol.RoleViewer), leaver.as(protocol.RoleViewer)); c != 403 {
		t.Fatalf("an admin signs a key set: %d", c)
	}
	if c := postSet(owner, owner.as(protocol.RoleAdmin), admin.as(protocol.RoleAdmin), operator.as(protocol.RoleOperator), viewer.as(protocol.RoleViewer), leaver.as(protocol.RoleViewer)); c != 400 {
		t.Fatalf("the last owner demoted: %d", c)
	}
	if c := postSet(owner, owner.admin, admin.as(protocol.RoleAdmin), operator.as(protocol.RoleAdmin), viewer.as(protocol.RoleViewer), leaver.as(protocol.RoleViewer)); c != 200 {
		t.Fatalf("an owner promotes the operator: %d", c)
	}
	if c := postSet(leaver, owner.admin, admin.as(protocol.RoleAdmin), operator.as(protocol.RoleAdmin), viewer.as(protocol.RoleViewer)); c != 200 {
		t.Fatalf("a viewer leaves: %d", c)
	}
	waitFor(t, 10*time.Second, func() bool {
		tr, _ := agent.LoadTrust(paths)
		r, _ := protocol.KeyRole(tr.AdminKeys, operator.admin.KeyID)
		_, left := protocol.KeyRole(tr.AdminKeys, leaver.admin.KeyID)
		return tr.KeySetVersion == 3 && r == protocol.RoleAdmin && !left
	})
	if c := hubGet(t, addr, leaver.token, "/api/v1/machines", nil); c != 401 {
		t.Fatalf("the device that left still reads: %d", c)
	}
	// The promoted operator's token got the admin scopes, from the signed set.
	if c := hubGet(t, addr, operator.token, "/api/v1/enrollment-tokens", nil); c != 200 {
		t.Fatalf("promoted to admin: %d", c)
	}
	var sets protocol.KeySets
	if c := hubGet(t, addr, viewer.token, "/api/v1/admin-devices/keysets?after=1", &sets); c != 200 || len(sets.KeySets) != 2 {
		t.Fatalf("key set chain: %d %d", c, len(sets.KeySets))
	}
}

func e2eScriptArgs() map[string]any {
	var m map[string]any
	json.Unmarshal(e2eScript(), &m)
	return m
}
