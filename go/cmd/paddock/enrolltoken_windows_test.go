//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// --token-file on Windows: read only when SYSTEM, Administrators and the
// owner alone can read the file.
func TestTokenFileACLWindows(t *testing.T) {
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if ok, err := windows.Token(0).IsMember(admins); err != nil || !ok {
		t.Skip("enroll runs elevated; so must this")
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := tu.User.Sid.String()
	path := filepath.Join(t.TempDir(), "token.txt")
	os.WriteFile(path, []byte("et_abc.DEF-123\n"), 0o600)
	// Owned by this user, as when the admin app writes the file: an elevated
	// process's new files may be owned by Administrators instead, and then
	// this user's own entry is someone else's.
	set := func(sddl string) {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, _ := sd.DACL()
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			tu.User.Sid, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	set("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me + ")")
	if tok, err := readTokenFile(path); err != nil || tok != "et_abc.DEF-123" {
		t.Fatalf("locked down: %q %v", tok, err)
	}
	set("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me + ")(A;;FR;;;BU)")
	if _, err := readTokenFile(path); err == nil || !strings.Contains(err.Error(), "can read") {
		t.Fatalf("readable by Users: %v", err)
	}
}
