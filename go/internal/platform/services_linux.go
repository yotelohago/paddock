package platform

import (
	"context"
	"os"
	"strconv"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var _ ServiceWatcher = linux{}

// systemdRunning: systemctl exists and systemd is the init (not a container
// or an OpenRC system that happens to ship systemctl).
func systemdRunning() bool {
	if _, err := LookPath("systemctl"); err != nil {
		return false
	}
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func collectServicesLinux(ctx context.Context, inv *protocol.Inventory) error {
	switch {
	case systemdRunning():
		out, err := Run(ctx, "", "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
		if err != nil {
			return err
		}
		inv.Services = ParseSystemctlUnits(out)
	case hasRCStatus():
		out, err := Run(ctx, "", "rc-status", "--servicelist")
		if err != nil {
			return err
		}
		inv.Services = infoList(ParseRCStatus(out))
	}
	return nil
}

func hasRCStatus() bool { _, err := LookPath("rc-status"); return err == nil }

func (linux) ServiceStates(ctx context.Context, names []string) (map[string]ServiceStatus, error) {
	if len(names) == 0 {
		return map[string]ServiceStatus{}, nil
	}
	switch {
	case systemdRunning():
		args := append([]string{"show", "-p", "Id,LoadState,ActiveState,SubState,MainPID", "--"}, names...)
		out, err := Run(ctx, "", "systemctl", args...)
		if err != nil {
			return nil, err
		}
		return ParseSystemctlShow(out, names), nil
	case hasRCStatus():
		out, err := Run(ctx, "", "rc-status", "--servicelist")
		if err != nil {
			return nil, err
		}
		return statesFor(ParseRCStatus(out), names), nil
	}
	return statesFor(nil, names), nil
}

// ProcessCPU reads utime+stime from /proc (USER_HZ is 100 on every Linux we run on).
func (linux) ProcessCPU(_ context.Context, pid int) (time.Duration, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	ticks, ok := ParseProcStatCPU(b)
	return time.Duration(ticks) * 10 * time.Millisecond, ok
}
