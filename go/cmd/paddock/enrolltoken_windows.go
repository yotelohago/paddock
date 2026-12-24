//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yotelohago/paddock/go/internal/agent"
)

// checkTokenFileOwner reads the token file's owner and DACL (its ACL, not
// its mode, says who can read it on Windows): owned by SYSTEM,
// Administrators or an administrator, readable by nobody else (see
// checkTokenFileACL).
func checkTokenFileOwner(path string, _ os.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("--token-file: reading the permissions of %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("--token-file: can't read the owner of %s", path)
	}
	ownerOK, ownerName := agent.TrustedOwner(owner)
	dacl, _, err := sd.DACL()
	if err != nil && !errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return fmt.Errorf("--token-file: reading the permissions of %s: %w", path, err)
	}
	if dacl == nil {
		return checkTokenFileACL(path, ownerOK, ownerName, true, nil)
	}
	trusted := []*windows.SID{owner}
	for _, k := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid,
		windows.WinCreatorOwnerSid, windows.WinCreatorOwnerRightsSid} {
		if s, err := windows.CreateWellKnownSid(k); err == nil {
			trusted = append(trusted, s)
		}
	}
	var aces []tokenFileACE
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("--token-file: reading the permissions of %s: %w", path, err)
		}
		e := tokenFileACE{Mask: uint32(ace.Mask), InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			e.Allow = true
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			e.Who = sid.String()
			if a, d, _, err := sid.LookupAccount(""); err == nil {
				e.Who = d + `\` + a
			}
			for _, s := range trusted {
				if windows.EqualSid(s, sid) {
					e.Trusted = ownerOK || s != owner
				}
			}
			if !e.Trusted && sid.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
				e.Trusted = true // TrustedInstaller
			}
		case windows.ACCESS_DENIED_ACE_TYPE, 6, 10, 12: // denied, denied object, denied callback (object)
			e.Deny = true
		}
		aces = append(aces, e)
	}
	return checkTokenFileACL(path, ownerOK, ownerName, false, aces)
}

// openNoFollow opens path without following a reparse point (symlink,
// junction), and refuses one.
func openNoFollow(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%s is a link or a folder", path)
	}
	return os.NewFile(uintptr(h), path), nil
}
