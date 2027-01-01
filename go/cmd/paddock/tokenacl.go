package main

import "fmt"

// On Windows a file's ACL says who can read it (modes mean nothing), so
// --token-file there checks the owner and every entry of the DACL. The
// decision is OS-agnostic so it's tested everywhere.

// tokenFileACE is one entry of a token file's DACL.
type tokenFileACE struct {
	Allow, Deny bool // neither: an entry type this check doesn't know
	InheritOnly bool // applies only to what's created inside (not to a file)
	Mask        uint32
	Trusted     bool   // SYSTEM, Administrators, TrustedInstaller, OWNER RIGHTS, CREATOR OWNER, or the (trusted) owner
	Who         string // for messages
}

// tokenReadMask: rights that read the file, or let someone grant themselves
// that (WRITE_DAC, WRITE_OWNER): FILE_READ_DATA, GENERIC_READ, GENERIC_ALL,
// MAXIMUM_ALLOWED.
const tokenReadMask = 0x1 | 0x80000000 | 0x10000000 | 0x40000 | 0x80000 | 0x02000000

// tokenFileACLHint names SYSTEM and Administrators by SID: the group's name
// is translated on other Windows languages, where "Administrators" fails.
const tokenFileACLHint = `icacls "%s" /inheritance:r /grant:r *S-1-5-18:R *S-1-5-32-544:R (SYSTEM and Administrators)`

// checkTokenFileACL: the owner is trusted, and only trusted accounts can
// read the file.
func checkTokenFileACL(path string, ownerTrusted bool, ownerName string, nullDACL bool, aces []tokenFileACE) error {
	if !ownerTrusted {
		return fmt.Errorf("--token-file: %s must be owned by SYSTEM, Administrators or a local administrator, not %s: icacls \"%s\" /setowner *S-1-5-32-544 (Administrators)", path, ownerName, path)
	}
	if nullDACL {
		return fmt.Errorf("--token-file: everyone can read %s; limit it: "+tokenFileACLHint, path, path)
	}
	for _, a := range aces {
		switch {
		case a.InheritOnly || a.Deny || a.Allow && (a.Trusted || a.Mask&tokenReadMask == 0):
			continue
		case !a.Allow:
			return fmt.Errorf("--token-file: %s has a permission entry of a kind this check doesn't know; limit it: "+tokenFileACLHint, path, path)
		}
		return fmt.Errorf("--token-file: %s can read %s; limit it: "+tokenFileACLHint, a.Who, path, path)
	}
	return nil
}
