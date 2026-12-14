package platform

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var _ ServiceWatcher = darwin{}

// launchd jobs of the agent's domain (the system domain: the agent runs as root).
func launchdJobs(ctx context.Context) (map[string]ServiceStatus, error) {
	out, err := Run(ctx, "", "/bin/launchctl", "list")
	if err != nil {
		return nil, err
	}
	return ParseLaunchctlList(out), nil
}

func collectServicesDarwin(ctx context.Context, inv *protocol.Inventory) error {
	jobs, err := launchdJobs(ctx)
	if err != nil {
		return err
	}
	inv.Services = infoList(jobs)
	return nil
}

func (darwin) ServiceStates(ctx context.Context, names []string) (map[string]ServiceStatus, error) {
	if len(names) == 0 {
		return map[string]ServiceStatus{}, nil
	}
	jobs, err := launchdJobs(ctx)
	if err != nil {
		return nil, err
	}
	return statesFor(jobs, names), nil
}

func (darwin) ProcessCPU(ctx context.Context, pid int) (time.Duration, bool) {
	out, err := Run(ctx, "", "/bin/ps", "-o", "time=", "-p", strconv.Itoa(pid))
	if err != nil {
		return 0, false
	}
	return ParsePsTime(string(out))
}

func collectUsersDarwin(ctx context.Context, inv *protocol.Inventory) error {
	out, err := Run(ctx, "", "/usr/bin/dscl", ".", "-readall", "/Users", "UniqueID", "UserShell", "NFSHomeDirectory", "RealName")
	if err != nil {
		return err
	}
	var admins []string
	if g, err := Run(ctx, "", "/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership"); err == nil {
		if _, v, ok := strings.Cut(string(g), ":"); ok {
			admins = strings.Fields(v)
		}
	}
	inv.LocalUsers = ParseDsclUsers(out, admins)
	return nil
}

// darwinSoftware: applications (Info.plist of each .app in /Applications
// and ~/Applications of local users is not read: system-wide only) plus
// Homebrew formulae and casks, listed as the Homebrew owner.
func darwinSoftware(opts Options, brewPrefix string) func(ctx context.Context) ([]protocol.Software, error) {
	return func(ctx context.Context) ([]protocol.Software, error) {
		var list []protocol.Software
		for _, dir := range []string{"/Applications", "/Applications/Utilities"} {
			apps, _ := filepath.Glob(filepath.Join(dir, "*.app"))
			for _, app := range apps {
				out, err := Run(ctx, "", "/usr/bin/plutil", "-convert", "json", "-o", "-", filepath.Join(app, "Contents", "Info.plist"))
				if err != nil {
					continue
				}
				var p struct {
					Name    string `json:"CFBundleName"`
					Display string `json:"CFBundleDisplayName"`
					Version string `json:"CFBundleShortVersionString"`
					Build   string `json:"CFBundleVersion"`
					ID      string `json:"CFBundleIdentifier"`
				}
				if json.Unmarshal(out, &p) != nil {
					continue
				}
				name := strings.TrimSuffix(filepath.Base(app), ".app")
				v := p.Version
				if v == "" {
					v = p.Build
				}
				list = append(list, protocol.Software{Name: name, Version: v, Source: "app", ID: p.ID})
			}
		}
		if hasBrew() {
			u := opts.BrewUser
			if u == "" {
				u = ownerOf(brewPrefix)
			}
			if u != "" && u != "root" {
				if out, err := Run(ctx, u, "brew", "list", "--versions", "--formula"); err == nil {
					list = append(list, ParseBrewVersions(out, "brew")...)
				}
				if out, err := Run(ctx, u, "brew", "list", "--versions", "--cask"); err == nil {
					list = append(list, ParseBrewVersions(out, "cask")...)
				}
			}
		}
		return list, nil
	}
}

func hasBrew() bool { _, err := LookPath("brew"); return err == nil }
