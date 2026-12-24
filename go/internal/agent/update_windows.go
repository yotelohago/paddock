//go:build windows && !readonly

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func (r *runner) installUpdate(ctx context.Context, inst protocol.AgentInstall, args protocol.UpdateAgentArgs, file, dir string, say func(string, ...any)) (installStep, error) {
	if inst.Kind != protocol.InstallMSI {
		return installStep{}, fmt.Errorf("no update method for a %s install on Windows", inst.Kind)
	}
	msiexec := filepath.Join(platform.SystemDir(), "msiexec.exe")
	if _, err := os.Stat(msiexec); err != nil {
		return installStep{}, err
	}
	logPath := filepath.Join(dir, "msiexec.log")
	// The MSI stops the Paddock service, upgrades it and starts it again
	// (enrollment and state in %ProgramData%\Paddock are kept), so it must
	// outlive this process: started detached, after the result is reported.
	argv := []string{msiexec, "/i", file, "/qn", "/norestart", "/l*v", logPath}
	say("installing %s with msiexec (log: %s)", args.Artifact, logPath)
	say("the installer restarts the Paddock service; the agent reports %s when it reconnects", args.Version)
	return installStep{keepDir: true, run: func() {
		time.Sleep(500 * time.Millisecond) // let the result reach the hub
		if err := startDetachedWindows(argv); err != nil {
			r.a.Log.Error("agent update: starting msiexec failed", "err", err)
		}
	}}, nil
}

func startDetachedWindows(argv []string) error {
	start := func(flags uint32) error {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	base := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS)
	if err := start(base | windows.CREATE_BREAKAWAY_FROM_JOB); err == nil {
		return nil
	}
	return start(base) // not in a job that allows breaking away
}
