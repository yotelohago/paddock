package protocol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// The role table and the command classification match the shared fixture
// (the Swift package and the Kotlin core check the same file).
func TestRolesFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "roles", "rights.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Roles             []string          `json:"roles"`
		CommandClasses    []string          `json:"commandClasses"`
		HubScopes         []string          `json:"hubScopes"`
		AbsentRoleMeans   string            `json:"absentRoleMeans"`
		Rights            map[string]Rights `json:"rights"`
		UnknownRoleRights Rights            `json:"unknownRoleRights"`
		SecretDelivery    struct {
			CommandClass   string `json:"commandClass"`
			NeedsVaultRead bool   `json:"needsVaultRead"`
		} `json:"secretDelivery"`
		Commands []struct {
			Kind  string          `json:"kind"`
			Args  json.RawMessage `json:"args"`
			Class string          `json:"class"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Roles, Roles) || !slices.Equal(f.CommandClasses, CommandClasses) || !slices.Equal(f.HubScopes, HubScopes) {
		t.Fatalf("lists: %v %v %v", f.Roles, f.CommandClasses, f.HubScopes)
	}
	if EffectiveRole("") != f.AbsentRoleMeans {
		t.Fatal("absent role")
	}
	if len(f.Rights) != len(Roles) {
		t.Fatalf("rights for %d roles", len(f.Rights))
	}
	for role, want := range f.Rights {
		if got := RightsOf(role); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, fixture %+v", role, got, want)
		}
	}
	if got := RightsOf("superuser"); !reflect.DeepEqual(got, f.UnknownRoleRights) {
		t.Errorf("unknown role: %+v", got)
	}
	if !reflect.DeepEqual(RightsOf(""), RightsOf(RoleOwner)) {
		t.Error("absent role isn't owner")
	}
	if f.SecretDelivery.CommandClass != SecretDeliveryClass || !f.SecretDelivery.NeedsVaultRead {
		t.Error("secret delivery")
	}
	for role := range f.Rights {
		r := RightsOf(role)
		if r.AllowsSecretDelivery() != (r.VaultRead && r.AllowsCommand(f.SecretDelivery.CommandClass)) {
			t.Errorf("%s: secret delivery", role)
		}
	}
	// Every kind this version knows is classified explicitly in the fixture.
	known := map[string]bool{}
	for _, c := range f.Commands {
		known[c.Kind] = true
		if got := CommandClass(c.Kind, c.Args); got != c.Class {
			t.Errorf("%s %s: class %s, fixture %s", c.Kind, c.Args, got, c.Class)
		}
	}
	for _, k := range []string{KindShell, KindRefreshInventory, KindCheckUpdates, KindInstallUpdates, KindReboot, KindShutdown,
		KindLockScreen, KindLimaCtl, KindInstallSSHKey, KindSetConfig, KindResetConfig, KindKillProcess, KindContainer,
		KindUpdateAgent, KindWakeOnLan, KindNoSleep} {
		if !known[k] {
			t.Errorf("kind %s isn't in the fixture", k)
		}
	}
	if CommandClass(KindContainer, json.RawMessage(`not json`)) != ClassShell {
		t.Error("unparseable args must be shell")
	}
}

func TestKeySetRulesFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "roles", "keysets.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Name    string     `json:"name"`
			Current []AdminKey `json:"current"`
			Next    []AdminKey `json:"next"`
			Signer  string     `json:"signer"`
			Error   *string    `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) < 10 {
		t.Fatalf("%d cases", len(f.Cases))
	}
	for _, c := range f.Cases {
		err := CheckKeySetRoles(c.Current, c.Next, c.Signer)
		var re *KeySetRuleError
		switch {
		case c.Error == nil && err != nil:
			t.Errorf("%s: refused: %v", c.Name, err)
		case c.Error != nil && (!errors.As(err, &re) || re.Code != *c.Error):
			t.Errorf("%s: want %s, got %v", c.Name, *c.Error, err)
		}
	}
}
