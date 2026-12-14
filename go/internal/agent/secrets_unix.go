//go:build !readonly && !windows

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
)

// secureSecretsDir: root-owned, 0711, so owners can open their own file by
// path but nobody can list the folder.
func secureSecretsDir(dir string) error { return os.Chmod(dir, 0o711) }

// secureSecretFile: 0400, owned by owner (and its primary group) or root.
func secureSecretFile(path, owner string) error {
	if owner != "" && owner != "root" {
		u, err := user.Lookup(owner)
		if err != nil {
			return fmt.Errorf("user %s: %w", owner, err)
		}
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		if os.Geteuid() == 0 {
			if err := os.Chown(path, uid, gid); err != nil {
				return err
			}
		} else if os.Geteuid() != uid {
			return fmt.Errorf("the agent isn't root, so the file can't be given to %s", owner)
		}
	}
	return os.Chmod(path, 0o400)
}

// restartService restarts a systemd unit (only if it's running) or a
// launchd job, without a shell.
func restartService(ctx context.Context, name string) error {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.CommandContext(ctx, "/bin/launchctl", "kickstart", "-k", "system/"+name)
	} else {
		cmd = exec.CommandContext(ctx, "systemctl", "try-restart", "--", name)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, trimOut(out))
	}
	return nil
}

func trimOut(b []byte) string {
	if len(b) > 300 {
		b = b[:300]
	}
	return string(b)
}
