//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/platform"
)

// The agent on macOS: a LaunchDaemon (root) running a copy of the binary in a
// root-owned folder, so it never runs a file a normal user could replace (an
// app in /Applications belongs to the user who dragged it there).
const (
	daemonLabel = "com.yotelohago.paddock.agent"
	daemonPlist = "/Library/LaunchDaemons/" + daemonLabel + ".plist"
	daemonBase  = "/Library/Application Support/Paddock"
	daemonBin   = daemonBase + "/bin/paddock"
	daemonLogs  = "/Library/Logs/Paddock"
)

func runningAsService() bool { return false }

func runService() {}

func agentService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: paddock agent service install [--hub URL --token-file F|--token T [--hub-fingerprint FP] [--admin-keys ID,ID]] | uninstall | start | stop | status [--json]")
	}
	switch args[0] {
	case "install":
		return daemonInstall(args[1:])
	case "uninstall":
		return daemonUninstall(args[1:])
	case "start":
		if err := needRoot(); err != nil {
			return err
		}
		return bootstrap()
	case "stop":
		if err := needRoot(); err != nil {
			return err
		}
		return launchctl("bootout", "system/"+daemonLabel)
	case "status":
		return daemonStatus(len(args) > 1 && args[1] == "--json")
	}
	return fmt.Errorf("unknown service command %q", args[0])
}

func needRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("run as root (sudo)")
	}
	return nil
}

func launchctl(args ...string) error {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func daemonLoaded() bool {
	return exec.Command("/bin/launchctl", "print", "system/"+daemonLabel).Run() == nil
}

func bootstrap() error {
	if daemonLoaded() {
		return launchctl("kickstart", "-k", "system/"+daemonLabel)
	}
	return launchctl("bootstrap", "system", daemonPlist)
}

// daemonPlistXML is the LaunchDaemon definition. Every value is a constant.
func daemonPlistXML() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + daemonLabel + `</string>
  <key>ProgramArguments</key>
  <array><string>` + daemonBin + `</string><string>agent</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>` + daemonLogs + `/agent.log</string>
  <key>StandardErrorPath</key><string>` + daemonLogs + `/agent.log</string>
</dict>
</plist>
`)
}

// paddock agent service install [--hub … --token-file … …] (or the token in
// PADDOCK_ENROLL_TOKEN, or --token)
//
// Installs (or updates) the binary and the LaunchDaemon, enrolls when --hub
// and --token are given and this Mac isn't enrolled yet, and starts the agent
// once it is enrolled. Running it again with a newer binary updates the agent.
func daemonInstall(args []string) error {
	fs := flag.NewFlagSet("agent service install", flag.ContinueOnError)
	hub := fs.String("hub", "", "hub URL to enroll with, e.g. https://mini-01.local:8080 (http:// only for a hub on this machine)")
	var token, tokenFile string
	tokenFlags(fs, &token, &tokenFile)
	hubFP := fs.String("hub-fingerprint", "", "hub TLS key fingerprint to pin")
	keys := fs.String("admin-keys", "", "admin key ids to trust (comma-separated)")
	hubCA := fs.String("hub-ca", "", "trust the hub by certificate authority: system or a PEM file")
	replace := fs.Bool("replace", false, "drop an existing enrollment first (e.g. its hub was reset)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token, err := enrollToken(token, tokenFile)
	if err != nil {
		return err
	}
	if (*hub == "") != (token == "") {
		return errors.New("--hub and the token go together")
	}
	if *hub != "" {
		if err := agent.CheckHubURL(*hub); err != nil {
			return fmt.Errorf("--hub: %w", err) // before installing anything
		}
	}
	if err := needRoot(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	for _, d := range []string{daemonBase, filepath.Dir(daemonBin)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := os.Chown(d, 0, 0); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(daemonLogs, 0o755); err != nil {
		return err
	}
	if self != daemonBin {
		if err := copyExecutable(self, daemonBin); err != nil {
			return fmt.Errorf("copy to %s: %w", daemonBin, err)
		}
	}
	if err := writeRootFile(daemonPlist, daemonPlistXML(), 0o644); err != nil {
		return err
	}

	paths := agent.DefaultPaths("")
	_, credErr := agent.LoadCredentials(paths)
	enrolled := credErr == nil
	// Read before --replace drops it: the credentials and the addresses the
	// hub announced, so enrolling again with the same hub keeps this Mac's record.
	prev := agent.ReadPrevious(paths)
	if *hub != "" {
		if enrolled && *replace {
			if daemonLoaded() {
				_ = launchctl("bootout", "system/"+daemonLabel)
			}
			if err := dropEnrollment(paths.StateDir); err != nil {
				return err
			}
			enrolled = false
		}
		if enrolled {
			return fmt.Errorf("this Mac's agent is already enrolled with a hub: pass --replace to drop that enrollment and enroll again (install.sh takes it too), or first run: sudo %q agent service uninstall --forget", daemonBin)
		}
		cfg, err := agent.LoadConfig(paths.ConfigFile)
		if err != nil {
			return err
		}
		if err := applyHubTrust(&cfg, paths, *hub, *hubFP, *hubCA); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		creds, err := agent.EnrollAgain(ctx, paths, cfg, *hub, token, splitIDs(*keys), platform.New(), prev)
		if err != nil {
			return fmt.Errorf("enroll: %w", err)
		}
		fmt.Printf("enrolled as %s\n", creds.AgentID)
		enrolled = true
	}
	if !enrolled {
		fmt.Printf("installed %s; enroll it (paddock agent enroll …), then: sudo paddock agent service start\n", daemonBin)
		return nil
	}
	if err := bootstrap(); err != nil {
		return err
	}
	fmt.Printf("started the Paddock agent (logs: %s/agent.log)\n", daemonLogs)
	return nil
}

// paddock agent service uninstall [--forget]: stops and removes the daemon
// and binary. --forget also deletes the enrollment (credentials, trust,
// buffer), so the Mac can be enrolled with another hub.
func daemonUninstall(args []string) error {
	if err := needRoot(); err != nil {
		return err
	}
	forget := len(args) > 0 && args[0] == "--forget"
	if daemonLoaded() {
		if err := launchctl("bootout", "system/"+daemonLabel); err != nil {
			return err
		}
	}
	// A No Sleep session with "lid closed" turned pmset disablesleep on: put it back.
	agent.RestoreNoSleepLid(context.Background(), agent.DefaultPaths(""))
	for _, p := range []string{daemonPlist, daemonBin} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if forget {
		paths := agent.DefaultPaths("")
		for _, p := range []string{paths.StateDir, paths.ConfigFile} {
			if err := os.RemoveAll(p); err != nil {
				return err
			}
		}
		fmt.Println("removed the Paddock agent and its enrollment")
		return nil
	}
	fmt.Printf("removed the Paddock agent (its enrollment stays in %s)\n", daemonBase)
	return nil
}

// daemonStatus works without root as far as it can (the plist and binary are
// world-readable; credentials are not).
func daemonStatus(asJSON bool) error {
	st := map[string]any{"installed": fileExists(daemonPlist) && fileExists(daemonBin), "binary": daemonBin}
	if out, err := exec.Command(daemonBin, "version").Output(); err == nil {
		st["version"] = strings.TrimSpace(string(out))
	}
	if os.Geteuid() == 0 {
		st["running"] = daemonLoaded()
		if c, err := agent.LoadCredentials(agent.DefaultPaths("")); err == nil {
			st["enrolled"], st["agentId"] = true, c.AgentID
		} else {
			st["enrolled"] = false
		}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(st)
	}
	for _, k := range []string{"installed", "running", "enrolled", "agentId", "version", "binary"} {
		if v, ok := st[k]; ok {
			fmt.Printf("%-9s %v\n", k+":", v)
		}
	}
	return nil
}

// dropEnrollment deletes the state of an enrollment (credentials, trust,
// buffer) but keeps machine-id, this Mac's identity.
func dropEnrollment(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.Name() == "machine-id" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(stateDir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// copyExecutable writes src to dst (root:wheel 0755) via a temporary file and
// a rename, so a running agent keeps its old file until it restarts.
func copyExecutable(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeRootFile(dst, b, 0o755)
}

func writeRootFile(dst string, b []byte, mode os.FileMode) error {
	if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, b) {
		return os.Chmod(dst, mode)
	}
	tmp := dst + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chown(tmp, 0, 0); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
