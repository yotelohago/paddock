package platform

import (
	"context"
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
