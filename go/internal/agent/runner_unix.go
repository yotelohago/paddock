//go:build !windows && !readonly

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"syscall"

	"github.com/yotelohago/paddock/go/internal/platform"
)

type credential = syscall.Credential

func powerArgv(action string) []string {
	switch {
	case runtime.GOOS == "darwin" && action == "reboot":
		return []string{"shutdown", "-r", "now"}
	case runtime.GOOS == "darwin":
		return []string{"shutdown", "-h", "now"}
	case action == "reboot":
		return []string{"systemctl", "reboot"}
	default:
		return []string{"systemctl", "poweroff"}
	}
}

func restartSelf() {
	exe, err := os.Executable()
	if err == nil {
		err = syscall.Exec(exe, os.Args, os.Environ())
	}
	// Exec only returns on failure; exiting lets launchd/systemd restart us.
	fmt.Fprintln(os.Stderr, "re-exec failed, exiting for the service manager to restart:", err)
	os.Exit(75)
}

func defaultShell() string {
	if runtime.GOOS == "darwin" {
		return "/bin/zsh"
	}
	return "/bin/sh"
}

func privateTempDir() (string, error) { return os.MkdirTemp("", "paddock-cmd-") }

func scriptFileName(shell string) string { return "script" }

func scriptCommand(shell, path string) *exec.Cmd { return exec.Command(shell, path) }

// giveTo hands the script to the user it runs as.
func giveTo(cred *credential, paths ...string) error {
	if cred == nil {
		return nil
	}
	for _, p := range paths {
		os.Chown(p, int(cred.Uid), int(cred.Gid))
	}
	return nil
}

func rootDir() string { return "/" }

// baseEnv: a command's environment. Root's PATH has only directories root
// alone can change (platform.RootPATH): a user's Homebrew there would run
// that user's code as root. Other users get their own tools too.
func baseEnv(home, uname string, asRoot bool) []string {
	path := platform.UserPATH()
	if asRoot {
		path = platform.RootPATH()
	}
	return []string{"PATH=" + path, "LANG=" + utf8Locale(), "HOME=" + home, "USER=" + uname, "LOGNAME=" + uname}
}

// runsAsRoot: a command with these credentials (nil: the agent's own) has
// root's rights.
func runsAsRoot(cred *credential) bool {
	if cred == nil {
		return os.Geteuid() == 0
	}
	return cred.Uid == 0
}

func setProcAttr(cmd *exec.Cmd, cred *credential) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: cred}
}

func terminate(cmd *exec.Cmd) { syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
func kill(cmd *exec.Cmd)      { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }

// resolveUser maps runAs to process credentials. nil cred = run as the agent itself.
func (r *runner) resolveUser(ctx context.Context, runAs string) (*credential, string, string, *cmdResult) {
	cur, _ := user.Current()
	name := runAs
	switch runAs {
	case "", "root":
		if os.Geteuid() != 0 {
			res := failed("runAs root requires the agent to run as root (it runs as %s)", cur.Username)
			return nil, "", "", &res
		}
		return nil, "/var/root", "root", nil
	case "consoleUser":
		s, _ := r.a.Platform.Sample(ctx)
		if s.ConsoleUser == nil {
			res := failed("noConsoleUser: nobody is logged in")
			return nil, "", "", &res
		}
		name = *s.ConsoleUser
	}
	u, err := user.Lookup(name)
	if err != nil {
		res := failed("unknown user %s", name)
		return nil, "", "", &res
	}
	if cur != nil && cur.Uid == u.Uid {
		return nil, u.HomeDir, u.Username, nil
	}
	if os.Geteuid() != 0 {
		res := failed("running as %s requires the agent to run as root", name)
		return nil, "", "", &res
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return &credential{Uid: uint32(uid), Gid: uint32(gid)}, u.HomeDir, u.Username, nil
}

func (r *runner) installWindowsUpdates(ctx context.Context, v verified, ids []string, all bool) cmdResult {
	return failed("Windows only")
}
