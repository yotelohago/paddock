package protocol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"testing"
)

func readFixture(t *testing.T, path ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{fixturesDir}, path...)...))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The permissions, presets, command → permission table and hub scopes
// match the shared fixture, and the presets reproduce the role table
// (`rights`) exactly.
func TestAccessRightsFixture(t *testing.T) {
	var f struct {
		Rights         map[string]Rights        `json:"rights"`
		Permissions    []Permission             `json:"permissions"`
		Presets        map[string][]AccessGrant `json:"presets"`
		HubScopeOf     map[string]string        `json:"hubScopeOf"`
		KindPermission struct {
			Kinds   map[string]string            `json:"kinds"`
			Actions map[string]map[string]string `json:"actions"`
			Unknown string                       `json:"unknown"`
		} `json:"kindPermission"`
		SecretDelivery struct {
			Permission string `json:"permission"`
		} `json:"secretDelivery"`
		AbsentAccessMeans string `json:"absentAccessMeans"`
		Commands          []struct {
			Kind       string          `json:"kind"`
			Args       json.RawMessage `json:"args"`
			Class      string          `json:"class"`
			Permission string          `json:"permission"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(readFixture(t, "roles", "rights.json"), &f); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.Permissions, Permissions) {
		t.Errorf("permissions differ:\n%+v\n%+v", f.Permissions, Permissions)
	}
	if len(f.Presets) != len(Roles) {
		t.Fatalf("presets for %d roles", len(f.Presets))
	}
	for role, want := range f.Presets {
		if got := Preset(role); !reflect.DeepEqual(got, want) {
			t.Errorf("preset %s: %+v, fixture %+v", role, got, want)
		}
	}
	if Preset("superuser") != nil || !reflect.DeepEqual(Preset(""), Preset(RoleOwner)) {
		t.Error("unknown or absent role preset")
	}
	// None (SPEC §34.4): no grant at all, contained in any access (even an
	// empty one), and a key with it has exactly its access.
	if p := Preset(RoleNone); p == nil || len(p) != 0 || !KnownRole(RoleNone) {
		t.Errorf("none's preset: %+v", p)
	}
	for _, access := range [][]AccessGrant{{}, Preset(RoleViewer), Preset(RoleVaultReader), {{Allow: []string{PermCmdPower}, Machines: MachineScope{IDs: []string{"m1"}}}}} {
		if !roleContained(RoleNone, access) {
			t.Errorf("none isn't contained in %+v", access)
		}
	}
	if !reflect.DeepEqual(f.HubScopeOf, hubScopeOf) {
		t.Errorf("hubScopeOf: %v", f.HubScopeOf)
	}
	for _, p := range Permissions {
		if HubScopeOf(p.Name) != f.HubScopeOf[p.Name] {
			t.Errorf("%s: hub scope", p.Name)
		}
	}
	for kind, want := range f.KindPermission.Kinds {
		if got := CommandPermission(kind, nil); got != want {
			t.Errorf("%s: %s, fixture %s", kind, got, want)
		}
	}
	for kind, acts := range f.KindPermission.Actions {
		for a, want := range acts {
			args, _ := json.Marshal(map[string]string{"action": a})
			if got := CommandPermission(kind, args); got != want {
				t.Errorf("%s %s: %s, fixture %s", kind, a, got, want)
			}
		}
		if got := CommandPermission(kind, json.RawMessage(`{"action":"fromTheFuture"}`)); got != f.KindPermission.Unknown {
			t.Errorf("%s: unknown action %s", kind, got)
		}
	}
	if CommandPermission("aKindFromTheFuture", nil) != f.KindPermission.Unknown || f.KindPermission.Unknown != PermCmdShell {
		t.Error("unknown kind")
	}
	// Every kind this version knows is in the table.
	for _, k := range []string{KindShell, KindRefreshInventory, KindCheckUpdates, KindInstallUpdates, KindReboot, KindShutdown,
		KindLockScreen, KindLimaCtl, KindInstallSSHKey, KindSetConfig, KindResetConfig, KindKillProcess, KindContainer,
		KindUpdateAgent, KindWakeOnLan, KindNoSleep, KindPowerSettings} {
		_, a := f.KindPermission.Kinds[k]
		_, b := f.KindPermission.Actions[k]
		if a == b {
			t.Errorf("kind %s: in kinds %v, in actions %v", k, a, b)
		}
	}
	if f.SecretDelivery.Permission != SecretDeliveryPermission || f.AbsentAccessMeans != "preset" {
		t.Error("secret delivery or absent access")
	}
	// The presets reproduce `rights`: a key whose access is its preset can
	// do exactly what its role can.
	for role, want := range f.Rights {
		k := KeyAccess{Role: role, Access: Preset(role)}
		presetManages := slices.ContainsFunc(Preset(role), func(g AccessGrant) bool { return slices.Contains(g.Allow, PermAccessManage) })
		if k.ManageAccess() != want.ManageAccess || presetManages != want.ManageAccess {
			t.Errorf("%s: manage access", role)
		}
		if ok, _ := k.Allows(PermVaultRead, ""); ok != want.VaultRead {
			t.Errorf("%s: vault read", role)
		}
		if ok, _ := k.Allows(PermVaultWrite, ""); ok != want.VaultWrite {
			t.Errorf("%s: vault write", role)
		}
		if got := k.HubScopes(); !slices.Equal(got, want.HubScopes) {
			t.Errorf("%s: hub scopes %v, rights %v", role, got, want.HubScopes)
		}
		if ok, _ := k.AllowsSecretDelivery("m1"); ok != RightsOf(role).AllowsSecretDelivery() {
			t.Errorf("%s: secret delivery", role)
		}
		for _, c := range f.Commands {
			viaClass := slices.Contains(want.Commands, c.Class)
			viaPerm, _ := k.AllowsCommand(c.Kind, c.Args, "m1")
			if viaClass != viaPerm {
				t.Errorf("%s %s %s: class says %v, preset %v", role, c.Kind, c.Args, viaClass, viaPerm)
			}
		}
	}
	for _, c := range f.Commands {
		if got := CommandPermission(c.Kind, c.Args); got != c.Permission {
			t.Errorf("%s %s: %s, fixture %s", c.Kind, c.Args, got, c.Permission)
		}
		if p, ok := PermissionNamed(c.Permission); !ok || p.Class != c.Class {
			t.Errorf("%s %s: %s is class %q, the command %q", c.Kind, c.Args, c.Permission, p.Class, c.Class)
		}
	}
}

// machinesJSON is a MachineSet as the fixture writes it: "all" or sorted ids.
func machinesJSON(m MachineSet) any {
	if m.All {
		return "all"
	}
	ids := []any{}
	keys := make([]string, 0, len(m.IDs))
	for id := range m.IDs {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		ids = append(ids, id)
	}
	return ids
}

func TestAccessEvalFixture(t *testing.T) {
	var f struct {
		Groups []AccessGroup `json:"groups"`
		Keys   []AdminKey    `json:"keys"`
		Cases  []struct {
			Name           string          `json:"name"`
			Signer         string          `json:"signer"`
			Machine        string          `json:"machine"`
			Kind           string          `json:"kind"`
			Args           json.RawMessage `json:"args"`
			Permission     string          `json:"permission"`
			SecretDelivery bool            `json:"secretDelivery"`
			Allowed        bool            `json:"allowed"`
			Reason         string          `json:"reason"`
		} `json:"cases"`
		Expect []struct {
			KeyID         string         `json:"keyId"`
			HubScopes     []string       `json:"hubScopes"`
			ManageAccess  bool           `json:"manageAccess"`
			Customised    bool           `json:"customised"`
			ScopeMachines map[string]any `json:"scopeMachines"`
			Machines      map[string]any `json:"machines"`
			Resolved      []AccessGrant  `json:"resolved"`
		} `json:"expect"`
	}
	if err := json.Unmarshal(readFixture(t, "roles", "access-eval.json"), &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 30 {
		t.Fatalf("%d cases", len(f.Cases))
	}
	set := KeySetPayload{Keys: f.Keys, Groups: f.Groups}
	if err := CheckKeySet(set, set, f.Keys[0].KeyID); err != nil {
		t.Fatalf("the fixture's set breaks a rule: %v", err)
	}
	for _, c := range f.Cases {
		var ok bool
		var why string
		k, found := AccessOf(f.Keys, f.Groups, c.Signer)
		switch {
		case !found:
			ok, why = false, RejectUnknownKey
		case c.SecretDelivery:
			ok, why = k.AllowsSecretDelivery(c.Machine)
		case c.Kind != "":
			if got := CommandPermission(c.Kind, c.Args); got != c.Permission {
				t.Errorf("%s: permission %s, fixture %s", c.Name, got, c.Permission)
			}
			ok, why = k.AllowsCommand(c.Kind, c.Args, c.Machine)
		default:
			ok, why = k.Allows(c.Permission, c.Machine)
		}
		if ok != c.Allowed || why != c.Reason {
			t.Errorf("%s: %v %q, fixture %v %q", c.Name, ok, why, c.Allowed, c.Reason)
		}
	}
	for _, e := range f.Expect {
		k, ok := AccessOf(f.Keys, f.Groups, e.KeyID)
		if !ok {
			t.Fatalf("%s isn't in the set", e.KeyID)
		}
		if got := k.HubScopes(); !slices.Equal(got, e.HubScopes) {
			t.Errorf("%s: scopes %v, fixture %v", e.KeyID[:4], got, e.HubScopes)
		}
		if k.ManageAccess() != e.ManageAccess || k.Customised() != e.Customised {
			t.Errorf("%s: manage access / customised", e.KeyID[:4])
		}
		for sc, want := range e.ScopeMachines {
			if got := machinesJSON(k.ScopeMachines(sc)); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: machines %v, fixture %v", e.KeyID[:4], sc, got, want)
			}
		}
		for p, want := range e.Machines {
			if got := machinesJSON(k.Machines(p)); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: machines %v, fixture %v", e.KeyID[:4], p, got, want)
			}
		}
		if e.Resolved != nil {
			if got := k.Resolved(); !reflect.DeepEqual(got, e.Resolved) {
				t.Errorf("%s: resolved %+v, fixture %+v", e.KeyID[:4], got, e.Resolved)
			}
			// What the hub stores evaluates as the key itself.
			r := KeyAccess{Role: k.Role, Access: k.Resolved()}
			for _, c := range f.Cases {
				if c.Signer != e.KeyID {
					continue
				}
				a, _ := k.Allows(c.Permission, c.Machine)
				b, _ := r.Allows(c.Permission, c.Machine)
				if a != b {
					t.Errorf("%s: resolved access differs", c.Name)
				}
			}
		}
	}
}

type keySetState struct {
	Keys   []AdminKey    `json:"keys"`
	Groups []AccessGroup `json:"groups"`
}

func TestAccessKeySetsFixture(t *testing.T) {
	var f struct {
		Cases []struct {
			Name    string          `json:"name"`
			Current keySetState     `json:"current"`
			Next    json.RawMessage `json:"next"`
			Signer  string          `json:"signer"`
			Error   *string         `json:"error"`
		} `json:"cases"`
		Drops []struct {
			Name    string      `json:"name"`
			Current keySetState `json:"current"`
			Next    keySetState `json:"next"`
			Signer  string      `json:"signer"`
			Drops   *string     `json:"drops"`
			KeyID   string      `json:"keyId"`
		} `json:"drops"`
		GivesNone []struct {
			Name    string      `json:"name"`
			Current keySetState `json:"current"`
			Next    keySetState `json:"next"`
			Keys    []string    `json:"keys"`
		} `json:"givesNone"`
	}
	if err := json.Unmarshal(readFixture(t, "roles", "access-keysets.json"), &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 20 || len(f.Drops) < 5 || len(f.GivesNone) < 5 {
		t.Fatalf("%d cases, %d drops, %d givesNone", len(f.Cases), len(f.Drops), len(f.GivesNone))
	}
	for _, c := range f.GivesNone {
		if got := GivesNone(c.Current.Keys, c.Next.Keys); !slices.Equal(got, c.Keys) {
			t.Errorf("%s: gives none to %v, fixture %v", c.Name, got, c.Keys)
		}
	}
	for _, c := range f.Cases {
		var next keySetState
		var err error
		if derr := json.Unmarshal(c.Next, &next); derr != nil {
			err = &KeySetRuleError{Code: "malformed", Detail: derr.Error()}
		} else {
			err = CheckKeySet(KeySetPayload{Keys: c.Current.Keys, Groups: c.Current.Groups},
				KeySetPayload{Keys: next.Keys, Groups: next.Groups}, c.Signer)
		}
		var re *KeySetRuleError
		switch {
		case c.Error == nil && err != nil:
			t.Errorf("%s: refused: %v", c.Name, err)
		case c.Error != nil && (!errors.As(err, &re) || re.Code != *c.Error):
			t.Errorf("%s: want %s, got %v", c.Name, *c.Error, err)
		}
	}
	for _, c := range f.Drops {
		what, key := DroppedAccess(KeySetPayload{Keys: c.Current.Keys, Groups: c.Current.Groups},
			KeySetPayload{Keys: c.Next.Keys, Groups: c.Next.Groups}, c.Signer)
		want := ""
		if c.Drops != nil {
			want = *c.Drops
		}
		if what != want || key != c.KeyID {
			t.Errorf("%s: %q %q, fixture %q %q", c.Name, what, key, want, c.KeyID)
		}
	}
	// The role-only cases keep their meaning under CheckKeySet.
	var roles struct {
		Cases []struct {
			Name    string     `json:"name"`
			Current []AdminKey `json:"current"`
			Next    []AdminKey `json:"next"`
			Signer  string     `json:"signer"`
			Error   *string    `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readFixture(t, "roles", "keysets.json"), &roles); err != nil {
		t.Fatal(err)
	}
	for _, c := range roles.Cases {
		a := CheckKeySetRoles(c.Current, c.Next, c.Signer)
		b := CheckKeySet(KeySetPayload{Keys: c.Current}, KeySetPayload{Keys: c.Next}, c.Signer)
		if (a == nil) != (b == nil) || a != nil && a.Error() != b.Error() {
			t.Errorf("%s: %v / %v", c.Name, a, b)
		}
	}
}

// The access fields are read with their keys exactly as named, so Go reads
// the same grants as Swift and Kotlin out of the same bytes.
func TestAccessJSON(t *testing.T) {
	var g AccessGrant
	if err := json.Unmarshal([]byte(`{"Allow":["cmd.shell"],"machines":"all"}`), &g); err == nil {
		t.Fatal("a case variant of allow was read as allow")
	}
	if err := json.Unmarshal([]byte(`{"allow":["cmd.shell"],"machines":{"Groups":["lab"],"ids":["m1"]},"LOGINS":["root"]}`), &g); err != nil {
		t.Fatal(err)
	}
	if g.Machines.Groups != nil || !slices.Equal(g.Machines.IDs, []string{"m1"}) || g.Logins != nil {
		t.Fatalf("case variants read: %+v", g)
	}
	for _, bad := range []string{`null`, `{"allow":null,"machines":"all"}`, `{"allow":["x"],"machines":null}`, `{"allow":["x"],"machines":"none"}`,
		`{"allow":["x"],"machines":5}`, `{"allow":"x","machines":"all"}`, `{"allow":["x"],"machines":"all","logins":"alex"}`} {
		if err := json.Unmarshal([]byte(bad), &g); err == nil {
			t.Errorf("%s decoded", bad)
		}
	}
	in := AccessGrant{Allow: []string{PermCmdPower}, Machines: MachineScope{Groups: []string{"lab"}}, Logins: []string{"alex"}}
	b, _ := json.Marshal(in)
	if string(b) != `{"allow":["cmd.power"],"machines":{"groups":["lab"]},"logins":["alex"]}` {
		t.Fatalf("%s", b)
	}
	var out AccessGrant
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("%+v %v", out, err)
	}
	b, _ = json.Marshal(AccessGrant{Allow: []string{}, Machines: AllMachines})
	if string(b) != `{"allow":[],"machines":"all"}` {
		t.Fatalf("%s", b)
	}
	// A set without access encodes as before (no access, no groups).
	b, _ = json.Marshal(KeySetPayload{T: KeySetPayloadType, Keys: []AdminKey{{KeyID: "k", PublicKey: "p"}}})
	var m map[string]json.RawMessage
	json.Unmarshal(b, &m)
	if _, ok := m["groups"]; ok || string(m["keys"]) != `[{"keyId":"k","publicKey":"p"}]` {
		t.Fatalf("%s", b)
	}
	b, _ = json.Marshal(KeySetPayload{Groups: []AccessGroup{}})
	json.Unmarshal(b, &m)
	if string(m["groups"]) != `[]` {
		t.Fatalf("an empty group list must stay: %s", b)
	}
}

// An agent knows the role none only when it reports the capability access;
// one that never reported its capabilities doesn't (fail closed).
func TestEnforcesAccess(t *testing.T) {
	for _, c := range []struct {
		caps []string
		want bool
	}{{nil, false}, {[]string{}, false}, {[]string{KindUpdateAgent, CapabilityRoles}, false}, {[]string{CapabilityRoles, CapabilityAccess}, true}} {
		if got := EnforcesAccess(c.caps); got != c.want {
			t.Errorf("%v: %v", c.caps, got)
		}
	}
}
