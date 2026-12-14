package platform

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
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

func collectUsersLinux(_ context.Context, inv *protocol.Inventory) error {
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return err
	}
	group, _ := os.ReadFile("/etc/group")
	minUID := 1000
	if b, err := os.ReadFile("/etc/login.defs"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "UID_MIN" {
				if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
					minUID = n
				}
			}
		}
	}
	inv.LocalUsers = ParsePasswd(passwd, group, minUID)
	return nil
}

func linuxSoftware(ctx context.Context) ([]protocol.Software, error) {
	switch {
	case hasTool("dpkg-query"):
		out, err := Run(ctx, "", "dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${Status}\n")
		return ParseTabbed(out, "deb"), err
	case hasTool("rpm"):
		out, err := Run(ctx, "", "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n")
		return ParseTabbed(out, "rpm"), err
	case hasTool("apk"):
		out, err := Run(ctx, "", "apk", "list", "--installed")
		return ParseApkInstalled(out), err
	}
	return nil, nil
}

func hasTool(name string) bool { _, err := LookPath(name); return err == nil }
