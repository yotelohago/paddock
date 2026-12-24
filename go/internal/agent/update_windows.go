//go:build windows && !readonly

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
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
		// The package msiexec installs is the one the admin signed: held
		// open so nobody can change or replace it, and hashed again from
		// that handle, until msiexec is done (or this agent is stopped by
		// the upgrade, which closes it).
		held, err := openHeldFile(file, args.SHA256)
		if err != nil {
			r.a.Log.Error("agent update: not installing", "err", err)
			return
		}
		p, err := startDetachedWindows(argv)
		if err != nil {
			held.Close()
			r.a.Log.Error("agent update: starting msiexec failed", "err", err)
			return
		}
		go func() {
			p.Wait()
			held.Close()
		}()
	}}, nil
}

// openHeldFile opens path for reading, sharing it only with other readers
// (no one can write, rename or delete it while it's open), refuses a link or
// a file with other names (hard links), and checks its SHA-256 from that
// handle. The caller closes it.
func openHeldFile(path, wantSHA256 string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		f.Close()
		return nil, fmt.Errorf("%s isn't a plain file", path)
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != wantSHA256 {
		f.Close()
		return nil, fmt.Errorf("SHA-256 of %s changed since it was checked: it is %s, the signed command expects %s", path, got, wantSHA256)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// startDetachedWindows starts argv outside the agent's process group (and
// job, where allowed), so it outlives the agent.
func startDetachedWindows(argv []string) (*os.Process, error) {
	start := func(flags uint32) (*os.Process, error) {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd.Process, nil
	}
	base := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS)
	if p, err := start(base | windows.CREATE_BREAKAWAY_FROM_JOB); err == nil {
		return p, nil
	}
	return start(base) // not in a job that allows breaking away
}
