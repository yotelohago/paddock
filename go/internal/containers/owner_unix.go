//go:build !windows

package containers

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// socketOwner: the user an engine's socket belongs to, after its symlinks
// ("" for root). On macOS /var/run/docker.sock usually leads to a user's
// Docker Desktop, OrbStack or Colima socket: that user's engine.
func socketOwner(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("can't read who owns %s", real)
	}
	if sys.Uid == 0 {
		return "", nil
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(sys.Uid), 10))
	if err != nil {
		return "", fmt.Errorf("%s belongs to uid %d, which isn't a user here", real, sys.Uid)
	}
	return u.Username, nil
}
