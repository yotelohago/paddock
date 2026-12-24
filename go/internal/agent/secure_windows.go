//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dataDirDACL: only LocalSystem and Administrators, full control, inherited
// by everything inside; nothing inherited from ProgramData (whose default
// ACL lets every user read, and create folders). The OWNER RIGHTS ACE takes
// away the owner's implicit right to change the permissions: whoever owns a
// file inside gets only to read them. File modes like 0600 mean nothing on
// Windows.
const dataDirDACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)"

// trustedInstallerSID is NT SERVICE\TrustedInstaller.
const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// SecureDataDir creates the agent's data directory (parent of agent.json and
// the state dir), or checks the one already there (see decideDataDir), and
// locks it down: owned by Administrators, only LocalSystem and
// Administrators can read or change anything in it.
func SecureDataDir(p Paths) error {
	dirs := []string{filepath.Dir(p.ConfigFile), p.StateDir}
	if parent := filepath.Dir(dirs[0]); parent != dirs[0] {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	sd, err := windows.SecurityDescriptorFromString(dataDirDACL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	for _, d := range dirs {
		if err := secureDir(d, admins); err != nil {
			return err
		}
		// PROTECTED: don't inherit from the parent; children inherit from us
		// (SetNamedSecurityInfo also re-applies that to what's inside).
		if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			return err
		}
	}
	return nil
}

// secureDir creates d locked down, or checks the directory there and makes
// Administrators its owner.
func secureDir(d string, admins *windows.SID) error {
	for attempt := 0; ; attempt++ {
		st, err := inspectDataDir(d)
		if err != nil {
			return err
		}
		act, err := decideDataDir(d, st)
		if err != nil {
			return err
		}
		if act == dataDirAdopt {
			if st.Owner != ownerSystem && st.Owner != ownerAdministrators {
				// Our own token holds Administrators as a possible owner
				// (elevated admin, LocalSystem): no privilege needed.
				if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
					admins, nil, nil, nil); err != nil {
					return fmt.Errorf("%s: making Administrators its owner: %w", d, err)
				}
			}
			return nil
		}
		err = createLockedDir(d)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) && attempt == 0 {
			continue // someone made it just now: check what it is
		}
		return err
	}
}

// createLockedDir creates d with its final owner and permissions from the
// start: there's never a moment it has ProgramData's.
func createLockedDir(d string) error {
	p, err := windows.UTF16PtrFromString(d)
	if err != nil {
		return err
	}
	// Owner Administrators; a token that can't assign it (not elevated)
	// creates it with its own user as the owner.
	for _, sddl := range []string{"O:BA" + dataDirDACL, dataDirDACL} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return err
		}
		sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		err = windows.CreateDirectory(p, sa)
		if !errors.Is(err, windows.ERROR_INVALID_OWNER) {
			return err
		}
	}
	return windows.ERROR_INVALID_OWNER
}

// inspectDataDir reads what's at d through one handle opened without
// following a reparse point, so the attributes and the owner are of the
// same object, the link itself if it is one.
func inspectDataDir(d string) (dataDirState, error) {
	p, err := windows.UTF16PtrFromString(d)
	if err != nil {
		return dataDirState{}, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return dataDirState{}, nil
	}
	if err != nil {
		return dataDirState{}, fmt.Errorf("%s: %w", d, err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return dataDirState{}, fmt.Errorf("%s: %w", d, err)
	}
	st := dataDirState{Exists: true,
		Reparse: info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0,
		IsDir:   info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0}
	if st.Reparse || !st.IsDir {
		return st, nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return dataDirState{}, fmt.Errorf("%s: reading its owner: %w", d, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return st, nil // ownerOther
	}
	st.Owner, st.OwnerName = classifyOwner(owner)
	return st, nil
}

// classifyOwner: who a directory's owner is (see dirOwner).
func classifyOwner(sid *windows.SID) (dirOwner, string) {
	switch {
	case sid.IsWellKnown(windows.WinLocalSystemSid):
		return ownerSystem, "SYSTEM"
	case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
		return ownerAdministrators, "Administrators"
	case sid.String() == trustedInstallerSID:
		return ownerTrustedInstaller, "TrustedInstaller"
	}
	name := sid.String()
	account, domain, use, err := sid.LookupAccount("")
	if err == nil {
		name = domain + `\` + account
	}
	if err == nil && use == windows.SidTypeUser && (isCurrentAdmin(sid) || isLocalAdmin(account, domain)) {
		return ownerAdminUser, name
	}
	return ownerOther, name
}

// isCurrentAdmin: sid is this process's own user, and this process runs
// with Administrators (an admin re-running enroll in an elevated shell).
func isCurrentAdmin(sid *windows.SID) bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !windows.EqualSid(tu.User.Sid, sid) {
		return false
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	member, err := windows.Token(0).IsMember(admins)
	return err == nil && member
}

// userInfo1 is USER_INFO_1.
type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

const userPrivAdmin = 2 // USER_PRIV_ADMIN

// isLocalAdmin: account is a local account of this computer in its
// Administrators group. A domain account can't be checked here: it's
// treated as anyone else (the error says how to take ownership).
func isLocalAdmin(account, domain string) bool {
	host, err := windows.ComputerName()
	if err != nil || !strings.EqualFold(host, domain) {
		return false
	}
	name, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return false
	}
	var buf *byte
	if windows.NetUserGetInfo(nil, name, 1, &buf) != nil || buf == nil {
		return false
	}
	defer windows.NetApiBufferFree(buf)
	return (*userInfo1)(unsafe.Pointer(buf)).Priv == userPrivAdmin
}

// TrustedOwner: sid is SYSTEM, Administrators, TrustedInstaller, this
// process's own (administrator) user or a local administrator; name is for
// messages. paddock agent enroll --token-file uses it for the token file.
func TrustedOwner(sid *windows.SID) (bool, string) {
	kind, name := classifyOwner(sid)
	return kind != ownerOther, name
}
