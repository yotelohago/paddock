//go:build windows

package agent

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// dataDirSDDL: only LocalSystem and Administrators, full control, inherited by
// everything inside; nothing inherited from ProgramData (whose default ACL
// lets every user read). File modes like 0600 mean nothing on Windows.
const dataDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// SecureDataDir creates the agent's data directory (parent of agent.json and
// the state dir) and locks it down so credentials and keys aren't readable by
// other users.
func SecureDataDir(p Paths) error {
	dirs := []string{filepath.Dir(p.ConfigFile), p.StateDir}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	for _, d := range dirs {
		// PROTECTED: don't inherit from the parent; children inherit from us.
		if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			return err
		}
	}
	return nil
}
