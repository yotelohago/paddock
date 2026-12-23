//go:build !windows

package main

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)

// checkTokenFileOwner wants mode 0600 exactly and an owner who is root, the
// user running this, or the user who ran sudo/pkexec to run it.
func checkTokenFileOwner(path string, fi os.FileInfo) error {
	if fi.Mode().Perm() != 0o600 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Errorf("--token-file: %s must have mode 0600 (chmod 600 it)", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("--token-file: can't read the owner of %s", path)
	}
	owner := uint64(st.Uid)
	allowed := []uint64{0, uint64(os.Getuid()), uint64(os.Geteuid())}
	for _, v := range []string{"SUDO_UID", "PKEXEC_UID"} {
		if u, err := strconv.ParseUint(os.Getenv(v), 10, 32); err == nil {
			allowed = append(allowed, u)
		}
	}
	for _, u := range allowed {
		if owner == u {
			return nil
		}
	}
	return fmt.Errorf("--token-file: %s must be owned by root or the user running this", path)
}

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}
