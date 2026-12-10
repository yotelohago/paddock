//go:build windows

package platform

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

var extraPath = []string{os.ExpandEnv(`${SystemRoot}\System32`), os.ExpandEnv(`${SystemRoot}\System32\WindowsPowerShell\v1.0`)}

const exeSuffix = ".exe"

func executable(fs.FileInfo) bool { return true }

// prepare keeps the service's environment (Windows tools need SystemRoot,
// ProgramData…), starts a new process group, and kills the whole tree on
// timeout. Running as another user isn't supported yet.
func prepare(cmd *exec.Cmd, asUser string) error {
	if asUser != "" {
		if cur, _ := user.Current(); cur == nil || !strings.EqualFold(cur.Username, asUser) {
			return errors.New("running a tool as another user is not supported on Windows")
		}
	}
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow}
	cmd.Cancel = func() error { return KillTree(cmd.Process.Pid) }
	return nil
}

const createNoWindow = 0x08000000

// KillTree ends a process and all its children (taskkill /T), falling back to
// killing just the process.
func KillTree(pid int) error {
	tk := exec.Command(os.ExpandEnv(`${SystemRoot}\System32\taskkill.exe`), "/T", "/F", "/PID", strconv.Itoa(pid))
	tk.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	if err := tk.Run(); err != nil {
		if p, ferr := os.FindProcess(pid); ferr == nil {
			return p.Kill()
		}
		return err
	}
	return nil
}
