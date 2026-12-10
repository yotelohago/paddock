//go:build !windows

package platform

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// extraPath covers tools installed outside a daemon's minimal PATH.
var extraPath = []string{"/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}

const exeSuffix = ""

func executable(st fs.FileInfo) bool { return st.Mode()&0o111 != 0 }

// prepare sets a clean environment, its own process group (so a timeout kills
// the whole tree) and, as root, another user's credentials.
func prepare(cmd *exec.Cmd, asUser string) error {
	cmd.Env = []string{"PATH=" + strings.Join(extraPath, ":"), "LANG=C", "LC_ALL=C", "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // whole group
	if asUser == "" {
		return nil
	}
	cur, _ := user.Current()
	if cur != nil && cur.Username == asUser {
		cmd.Env = append(cmd.Env, "HOME="+cur.HomeDir, "USER="+cur.Username)
		return nil
	}
	u, err := user.Lookup(asUser)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("running as %s requires root", asUser)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	cmd.Dir = u.HomeDir
	cmd.Env = append(cmd.Env, "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	return nil
}
