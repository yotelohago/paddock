//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func elevated(t *testing.T) {
	t.Helper()
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if ok, err := windows.Token(0).IsMember(admins); err != nil || !ok {
		t.Skip("needs an elevated (Administrators) token, as the agent has")
	}
}

// The data folder is created owned by Administrators with only SYSTEM and
// Administrators in a protected DACL plus an OWNER RIGHTS ACE, and checked
// again (not refused) on every start.
func TestSecureDataDirCreatesLockedDown(t *testing.T) {
	elevated(t)
	paths := DefaultPaths(filepath.Join(t.TempDir(), "Paddock"))
	for i := 0; i < 2; i++ {
		if err := SecureDataDir(paths); err != nil {
			t.Fatalf("run %d: %v", i+1, err)
		}
	}
	for _, d := range []string{filepath.Dir(paths.ConfigFile), paths.StateDir} {
		sd, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, _ := sd.Owner()
		if !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			t.Errorf("%s: owner %s", d, owner)
		}
		s := sd.String()
		if !strings.Contains(s, "D:P") || !strings.Contains(s, ";;;OW)") || strings.Contains(s, ";;;BU)") || strings.Contains(s, ";;;AU)") {
			t.Errorf("%s: %s", d, s)
		}
	}
}

// A junction planted where the data folder goes is refused, not followed.
func TestSecureDataDirRefusesJunction(t *testing.T) {
	elevated(t)
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	os.Mkdir(target, 0o700)
	dir := filepath.Join(base, "Paddock")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	err := SecureDataDir(DefaultPaths(dir))
	if err == nil || !strings.Contains(err.Error(), "junction") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "state")); err == nil {
		t.Fatal("followed the junction")
	}
}
