//go:build windows && !readonly

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/yotelohago/paddock/go/internal/platform"
)

// credential is unused on Windows: commands run as the service (LocalSystem).
type credential struct{}

func powerArgv(action string) []string {
	flag := "/r"
	if action == "shutdown" {
		flag = "/s"
	}
	// /d p:0:0 = "Other (Planned)", recorded in the system event log.
	return []string{"shutdown", flag, "/t", "0", "/d", "p:0:0", "/c", "Paddock: requested by an admin"}
}

// restartSelf exits; the service's recovery actions start it again.
func restartSelf() {
	fmt.Fprintln(os.Stderr, "exiting for the service manager to restart the agent")
	os.Exit(75)
}

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

func defaultShell() string {
	return filepath.Join(systemRoot(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
}

func privateTempDir() (string, error) { return os.MkdirTemp("", "paddock-cmd-") }

func shellKind(shell string) string {
	switch strings.ToLower(strings.TrimSuffix(filepath.Base(shell), filepath.Ext(shell))) {
	case "powershell", "pwsh":
		return "powershell"
	case "cmd":
		return "cmd"
	}
	return ""
}

// scriptFileName: PowerShell and cmd only run files with their extension.
func scriptFileName(shell string) string {
	switch shellKind(shell) {
	case "powershell":
		return "script.ps1"
	case "cmd":
		return "script.cmd"
	}
	return "script"
}

// psWrapper runs the user's script with UTF-8 output (Windows PowerShell 5.1
// otherwise writes in the console's legacy code page) and passes its exit
// code through. Fixed text; the script path arrives as an argument.
const psWrapper = "\ufeffparam([string]$Script)\r\n" +
	"[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)\r\n" +
	"$OutputEncoding = [Text.UTF8Encoding]::new($false)\r\n" +
	"$global:LASTEXITCODE = 0\r\n" +
	"& $Script\r\n" +
	"if (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }\r\n" +
	"exit $LASTEXITCODE\r\n"

func scriptCommand(shell, path string) *exec.Cmd {
	switch shellKind(shell) {
	case "powershell":
		// Windows PowerShell 5.1 reads BOM-less .ps1 files in the legacy code
		// page: re-save the script with a UTF-8 BOM.
		if b, err := os.ReadFile(path); err == nil && !strings.HasPrefix(string(b), "\ufeff") {
			os.WriteFile(path, append([]byte("\ufeff"), b...), 0o600)
		}
		wrapper := filepath.Join(filepath.Dir(path), "run.ps1")
		if err := os.WriteFile(wrapper, []byte(psWrapper), 0o600); err != nil {
			return exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
		}
		return exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", wrapper, path)
	case "cmd":
		return exec.Command(shell, "/d", "/c", path)
	}
	return exec.Command(shell, path)
}

func giveTo(*credential, ...string) error { return nil }

func rootDir() string {
	d := os.Getenv("SystemDrive")
	if d == "" {
		d = "C:"
	}
	return d + `\`
}

func baseEnv(home, uname string) []string { return os.Environ() }

const createNoWindow = 0x08000000

func setProcAttr(cmd *exec.Cmd, _ *credential) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow}
}

// Windows has no SIGTERM for console-less processes: end the whole tree.
func terminate(cmd *exec.Cmd) { platform.KillTree(cmd.Process.Pid) }
func kill(cmd *exec.Cmd)      { platform.KillTree(cmd.Process.Pid) }

func (r *runner) resolveUser(ctx context.Context, runAs string) (*credential, string, string, *cmdResult) {
	switch strings.ToLower(runAs) {
	case "", "root", "system":
		return nil, rootDir(), "SYSTEM", nil
	}
	res := failed("runAs %s is not supported on Windows yet: commands run as LocalSystem", runAs)
	return nil, "", "", &res
}

var updateID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// installUpdatesScript installs pending updates through the Windows Update
// Agent API. Update ids arrive as validated arguments, never in the text.
const installUpdatesScript = `param([switch]$All, [string]$Ids = '')
$ErrorActionPreference = 'Stop'
$idList = @($Ids -split ',' | Where-Object { $_ -ne '' })
$session = New-Object -ComObject Microsoft.Update.Session
$found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates
$todo = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $found) {
  if ($All -or $idList -contains $u.Identity.UpdateID) {
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    [void]$todo.Add($u)
    Write-Output ("selected: " + $u.Title)
  }
}
if ($todo.Count -eq 0) { Write-Output "nothing to install"; exit 0 }
$dl = $session.CreateUpdateDownloader(); $dl.Updates = $todo
Write-Output "downloading…"
[void]$dl.Download()
$inst = $session.CreateUpdateInstaller(); $inst.Updates = $todo
Write-Output "installing…"
$res = $inst.Install()
for ($i = 0; $i -lt $todo.Count; $i++) {
  $code = $res.GetUpdateResult($i).ResultCode  # 2 succeeded, 3 with errors, 4 failed, 5 aborted
  Write-Output ("{0}: {1}" -f $todo.Item($i).Title, @('not started','in progress','succeeded','succeeded with errors','failed','aborted')[$code])
}
if ($res.RebootRequired) { Write-Output "restart required" }
if ($res.ResultCode -ne 2) { exit 1 }
`

func (r *runner) installWindowsUpdates(ctx context.Context, v verified, ids []string, all bool) cmdResult {
	for _, id := range ids {
		if !updateID.MatchString(id) {
			return failed("invalid update id %q", id)
		}
	}
	dir, err := privateTempDir()
	if err != nil {
		return failed("temp dir: %v", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "install-updates.ps1")
	if err := os.WriteFile(path, []byte(installUpdatesScript), 0o600); err != nil {
		return failed("write script: %v", err)
	}
	argv := []string{defaultShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path}
	if all {
		argv = append(argv, "-All")
	} else {
		argv = append(argv, "-Ids", strings.Join(ids, ","))
	}
	return r.runCmd(ctx, v, exec.Command(argv[0], argv[1:]...), nil, rootDir(), "SYSTEM", nil)
}
