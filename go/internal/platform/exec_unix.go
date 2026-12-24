//go:build !windows

package platform

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// Where tools come from. Root (the agent, and commands that run as root)
// uses only directories root alone can change: a tool found anywhere a user
// can write (Homebrew's /opt/homebrew/bin, Linuxbrew, an Intel Mac's
// /usr/local/bin) would run that user's code as root. A command that runs
// as another user may use that user's own tools: it has only their rights.
var (
	// userToolDirs: a user's commands (brew, limactl, a user's engine CLI).
	userToolDirs = []string{"/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	// systemToolDirs: root's tools, first.
	systemToolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	// localToolDirs: root's too, but only while root alone can change them
	// (checked every time: Intel Homebrew gives /usr/local/bin to a user).
	localToolDirs = map[string][]string{"darwin": {"/usr/local/bin"}, "linux": {"/usr/local/sbin", "/usr/local/bin"}}
	// localInRootPATH: whether root's commands get them on PATH too. Not on
	// macOS, where app installers link /usr/local/bin entries into app
	// bundles a user owns (a name looked up by a script can't be checked).
	localInRootPATH = map[string]bool{"linux": true}

	goos    = runtime.GOOS
	geteuid = os.Geteuid
	// trustedOwner: who may own what root runs (root; tests add their uid).
	trustedOwner = func(uid uint32) bool { return uid == 0 }
	// chainTop: where rootOnlyChain stops ("": at /). Tests only: their
	// temporary directories sit under a world-writable /tmp on Linux.
	chainTop = ""
)

const exeSuffix = ""

// rootToolDirs: where root looks tools up, in order.
func rootToolDirs() []string {
	dirs := append([]string(nil), systemToolDirs...)
	for _, d := range localToolDirs[goos] {
		if RootOwned(d) == nil {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

// RootPATH is the PATH for commands that run as root: system directories
// only (on Linux also /usr/local/sbin and /usr/local/bin while only root can
// change them).
func RootPATH() string {
	dirs := append([]string(nil), systemToolDirs...)
	if localInRootPATH[goos] {
		for _, d := range localToolDirs[goos] {
			if RootOwned(d) == nil {
				dirs = append(dirs, d)
			}
		}
	}
	return strings.Join(dirs, ":")
}

// UserPATH is the PATH for commands that run as a (non-root) user.
func UserPATH() string { return strings.Join(userToolDirs, ":") }

// RunsAsRoot says whether a command run as asUser ("": the agent itself)
// has root's rights: the agent is root, or the user's uid is 0.
func RunsAsRoot(asUser string) (bool, error) {
	if asUser == "" {
		return geteuid() == 0, nil
	}
	if cur, _ := user.Current(); cur != nil && cur.Username == asUser {
		return geteuid() == 0, nil
	}
	u, err := user.Lookup(asUser)
	if err != nil {
		return false, err
	}
	return u.Uid == "0", nil
}

// LookPathAs finds a tool for running as asUser ("" or the agent's own
// user: the agent itself). It returns the file to execute and the argv[0]
// to give it: the name it was found by (multi-call binaries such as busybox
// pick their applet by it).
//
// For root, only rootToolDirs, and only a file RootExecutable accepts; the
// file executed is the one the symlinks lead to, so no link can be swapped
// between the check and the exec. An absolute name is checked the same way.
// Other users' tools may come from their own places (userToolDirs).
func LookPathAs(asUser, name string) (exe, argv0 string, err error) {
	root, err := RunsAsRoot(asUser)
	if err != nil {
		return "", "", err
	}
	if root {
		return lookPathRoot(name)
	}
	self := asUser == ""
	if cur, _ := user.Current(); cur != nil && cur.Username == asUser {
		self = true
	}
	if self { // an unprivileged agent (development): its own PATH first
		if p, err := exec.LookPath(name); err == nil {
			return p, p, nil
		}
	}
	if strings.ContainsRune(name, '/') {
		if isExecutable(name) {
			return name, name, nil
		}
		return "", "", fmt.Errorf("%s not found", name)
	}
	for _, dir := range userToolDirs {
		p := filepath.Join(dir, name)
		if isExecutable(p) {
			return p, p, nil
		}
	}
	return "", "", fmt.Errorf("%s not found", name)
}

// HasUserTool says whether a user's tool (brew, limactl) is installed in
// one of the usual places. It's never run as root: run it with LookPathAs
// for its user.
func HasUserTool(name string) bool {
	for _, dir := range userToolDirs {
		if isExecutable(filepath.Join(dir, name)) {
			return true
		}
	}
	return false
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

func lookPathRoot(name string) (string, string, error) {
	var cands []string
	if strings.ContainsRune(name, '/') {
		if !filepath.IsAbs(name) {
			return "", "", fmt.Errorf("%s: root runs tools by absolute path or from system directories only", name)
		}
		cands = []string{name}
	} else {
		for _, d := range rootToolDirs() {
			cands = append(cands, filepath.Join(d, name))
		}
	}
	var refused error
	for _, p := range cands {
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		real, err := RootExecutable(p)
		if err != nil {
			if refused == nil {
				refused = err
			}
			continue
		}
		return real, p, nil
	}
	if refused != nil {
		return "", "", refused
	}
	return "", "", fmt.Errorf("%s not found", name)
}

// RootExecutable checks that root may run path: after its symlinks, a
// regular executable file that only root can change, in directories only
// root can change, all the way up to /. It returns the resolved path, the
// one to execute.
func RootExecutable(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	st, err := os.Lstat(real)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return "", fmt.Errorf("refusing to run %s as root: not an executable file", path)
	}
	if err := rootOnlyChain(real); err != nil {
		return "", fmt.Errorf("refusing to run %s as root: %w", path, err)
	}
	return real, nil
}

// RootOwned checks that path (a file or a directory), after its symlinks,
// and every directory above it can only be changed by root.
func RootOwned(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	return rootOnlyChain(real)
}

// rootOnlyChain: real (symlinks already resolved) and each parent up to /
// is owned by root and not writable by its group or others.
func rootOnlyChain(real string) error {
	if !filepath.IsAbs(real) {
		return fmt.Errorf("%s isn't an absolute path", real)
	}
	for p := filepath.Clean(real); ; p = filepath.Dir(p) {
		if chainTop != "" && p == chainTop {
			return nil
		}
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s changed while it was checked", p)
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("can't read who owns %s", p)
		}
		if !trustedOwner(sys.Uid) {
			return fmt.Errorf("%s is owned by %s, not root", p, uidName(sys.Uid))
		}
		if perm := st.Mode().Perm(); perm&0o002 != 0 {
			return fmt.Errorf("everyone can write to %s", p)
		} else if perm&0o020 != 0 {
			return fmt.Errorf("its group can write to %s", p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

func uidName(uid uint32) string {
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		return u.Username
	}
	return "uid " + strconv.FormatUint(uint64(uid), 10)
}

// prepare sets a clean environment, its own process group (so a timeout kills
// the whole tree) and, as root, another user's credentials.
func prepare(cmd *exec.Cmd, asUser string) error {
	path := UserPATH()
	if root, _ := RunsAsRoot(asUser); root {
		path = RootPATH()
	}
	cmd.Env = []string{"PATH=" + path, "LANG=C", "LC_ALL=C", "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1"}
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
