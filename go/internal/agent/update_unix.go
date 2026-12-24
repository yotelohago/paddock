//go:build !windows && !readonly

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// updateUnit is the transient systemd unit that installs a package: outside
// the agent's own unit, so the package's restart of the agent doesn't kill it.
const updateUnit = "paddock-agent-update"

func (r *runner) installUpdate(ctx context.Context, inst protocol.AgentInstall, args protocol.UpdateAgentArgs, file, dir string, say func(string, ...any)) (installStep, error) {
	switch inst.Kind {
	case protocol.InstallMacOSService, protocol.InstallTarball:
		target, err := updateTarget(inst.Kind)
		if err != nil {
			return installStep{}, fmt.Errorf("can't find the running binary: %v", err)
		}
		if err := replaceBinary(ctx, file, target, args.Version, say); err != nil {
			return installStep{}, err
		}
		say("restarting the agent; it reports %s when it reconnects", args.Version)
		return installStep{run: r.restartAfterReport()}, nil

	case protocol.InstallDeb, protocol.InstallRPM, protocol.InstallAPK:
		argv := packageArgv(inst.Kind, file)
		tool, err := platform.LookPath(argv[0])
		if err != nil {
			return installStep{}, err
		}
		argv[0] = tool
		if systemd() {
			if sr, err := platform.LookPath("systemd-run"); err == nil {
				// A transient timer fires the install 2 s from now, so this
				// result is reported before the package restarts the agent.
				run := append([]string{"--unit=" + updateUnit, "--on-active=2", "--timer-property=AccuracySec=100ms",
					"--description=Paddock agent update", "--setenv=DEBIAN_FRONTEND=noninteractive", "--collect", "--quiet"}, argv...)
				out, err := platform.Run(ctx, "", sr, run...)
				if err != nil {
					return installStep{}, fmt.Errorf("systemd-run: %v %s", err, out)
				}
				say("installing %s with %s (systemd unit %s; journalctl -u %s shows its output)", args.Artifact, filepath.Base(tool), updateUnit, updateUnit)
				say("the package restarts the agent; it reports %s when it reconnects", args.Version)
				return installStep{keepDir: true, run: func() {}}, nil
			}
		}
		if !systemd() && !openrc() {
			// No service manager (a dev container, a plain `docker run`):
			// nothing restarts the agent after the package, so install now
			// and restart into the new binary ourselves.
			say("installing %s with %s (no service manager here: the agent restarts itself)", args.Artifact, filepath.Base(tool))
			ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ictx, argv[0], argv[1:]...)
			cmd.Env = append(baseEnv("/", "root", true), "DEBIAN_FRONTEND=noninteractive")
			cmd.Dir = "/"
			if out, err := cmd.CombinedOutput(); err != nil {
				return installStep{}, fmt.Errorf("%s: %v\n%s", filepath.Base(tool), err, lastLines(out, 20))
			}
			say("restarting the agent; it reports %s when it reconnects", args.Version)
			return installStep{run: r.restartAfterReport()}, nil
		}
		// OpenRC: the installer runs in its own session, so the package's
		// restart of the agent doesn't take it down too.
		say("installing %s with %s (output in %s)", args.Artifact, filepath.Base(tool), filepath.Join(dir, "install.log"))
		say("the package restarts the agent; it reports %s when it reconnects", args.Version)
		return installStep{keepDir: true, run: func() {
			time.Sleep(500 * time.Millisecond) // let the result reach the hub
			if err := startDetached(argv, filepath.Join(dir, "install.log")); err != nil {
				r.a.Log.Error("agent update: starting the installer failed", "err", err)
			}
		}}, nil
	}
	return installStep{}, fmt.Errorf("no update method for a %s install on this system", inst.Kind)
}

// packageArgv installs a downloaded package file (the agent's own package:
// its post-install script restarts the agent service).
func packageArgv(kind, file string) []string {
	switch kind {
	case protocol.InstallDeb:
		return []string{"dpkg", "-i", file}
	case protocol.InstallRPM:
		return []string{"rpm", "-U", file}
	}
	return []string{"apk", "add", "--allow-untrusted", "--no-interactive", file}
}

func systemd() bool {
	st, err := os.Stat("/run/systemd/system")
	return err == nil && st.IsDir()
}

// openrc: OpenRC booted this system (not just installed, as in a container).
func openrc() bool {
	_, err := os.Stat("/run/openrc/softlevel")
	return err == nil
}

// lastLines: the end of an installer's output, for the error.
func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func startDetached(argv []string, logPath string) error {
	log, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(baseEnv("/", "root", true), "DEBIAN_FRONTEND=noninteractive")
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // reaped if the agent is still around when it ends
	return nil
}
