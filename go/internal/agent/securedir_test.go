package agent

import (
	"strings"
	"testing"
)

func TestDecideDataDir(t *testing.T) {
	const p = `C:\ProgramData\Paddock`
	for _, tc := range []struct {
		name string
		st   dataDirState
		want dataDirAction
		err  string
	}{
		{"missing", dataDirState{}, dataDirCreate, ""},
		{"system", dataDirState{Exists: true, IsDir: true, Owner: ownerSystem}, dataDirAdopt, ""},
		{"administrators", dataDirState{Exists: true, IsDir: true, Owner: ownerAdministrators}, dataDirAdopt, ""},
		{"trusted installer", dataDirState{Exists: true, IsDir: true, Owner: ownerTrustedInstaller}, dataDirAdopt, ""},
		{"an admin, elevated", dataDirState{Exists: true, IsDir: true, Owner: ownerAdminUser, OwnerName: `MINI-01\alex`}, dataDirAdopt, ""},
		{"a user planted it", dataDirState{Exists: true, IsDir: true, Owner: ownerOther, OwnerName: `MINI-01\guest`}, 0, `owned by MINI-01\guest`},
		{"unknown owner", dataDirState{Exists: true, IsDir: true}, 0, "an unknown account"},
		{"junction", dataDirState{Exists: true, IsDir: true, Reparse: true, Owner: ownerAdministrators}, 0, "junction"},
		{"a file", dataDirState{Exists: true, Owner: ownerSystem}, 0, "isn't a folder"},
	} {
		got, err := decideDataDir(p, tc.st)
		if tc.err == "" && (err != nil || got != tc.want) {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
		if tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.err)
		}
	}
}
