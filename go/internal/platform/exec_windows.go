//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const exeSuffix = ".exe"

// SystemDir is %SystemRoot%\System32, from Windows itself (not the
// environment).
func SystemDir() string {
	if d, err := windows.GetSystemDirectory(); err == nil && d != "" {
		return d
	}
	return `C:\Windows\System32`
}

// PowerShellExe is Windows PowerShell, by absolute path.
func PowerShellExe() string {
	return filepath.Join(SystemDir(), `WindowsPowerShell\v1.0\powershell.exe`)
}

// systemToolDirs: the agent runs as LocalSystem, so it takes tools by name
// only from Windows' own directories, never from PATH (where installers add
// folders that ordinary users can sometimes write to).
func systemToolDirs() []string {
	return []string{SystemDir(), filepath.Join(SystemDir(), `WindowsPowerShell\v1.0`)}
}

// RunsAsRoot: commands run as the service account (LocalSystem).
func RunsAsRoot(asUser string) (bool, error) { return true, nil }

// LookPathAs finds a tool in Windows' own directories (or by absolute
// path); running as another user isn't supported.
func LookPathAs(asUser, name string) (exe, argv0 string, err error) {
	if asUser != "" {
		if cur, _ := user.Current(); cur == nil || !strings.EqualFold(cur.Username, asUser) {
			return "", "", errors.New("running a tool as another user is not supported on Windows")
		}
	}
	if filepath.IsAbs(name) {
		if st, err := os.Stat(name); err == nil && st.Mode().IsRegular() {
			return name, name, nil
		}
		return "", "", fmt.Errorf("%s not found", name)
	}
	if strings.ContainsAny(name, `\/:`) {
		return "", "", fmt.Errorf("%s: give a tool's name or its absolute path", name)
	}
	file := name
	if !strings.EqualFold(filepath.Ext(file), exeSuffix) {
		file += exeSuffix
	}
	for _, dir := range systemToolDirs() {
		p := filepath.Join(dir, file)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, p, nil
		}
	}
	return "", "", fmt.Errorf("%s not found", name)
}

// RootExecutable: on Windows a script's interpreter is the admin's choice,
// by absolute path (the agent runs as LocalSystem; there's no per-user tool
// directory it would pick up by name).
func RootExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s isn't an absolute path", path)
	}
	return path, nil
}

// RootOwned: not checked on Windows (nothing calls it there: containers
// aren't managed on Windows).
func RootOwned(path string) error { return errors.New("not supported on Windows") }

// HasUserTool: no per-user tools (brew, limactl) on Windows.
func HasUserTool(string) bool { return false }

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
	tk := exec.Command(filepath.Join(SystemDir(), "taskkill.exe"), "/T", "/F", "/PID", strconv.Itoa(pid))
	tk.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNoWindow}
	if err := tk.Run(); err != nil {
		if p, ferr := os.FindProcess(pid); ferr == nil {
			return p.Kill()
		}
		return err
	}
	return nil
}
