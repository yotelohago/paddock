package platform

import (
	"bufio"
	"bytes"
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Service monitoring (SPEC C1). Each OS lists its services (systemd units,
// OpenRC services, launchd jobs, Windows services) and reports the state and
// main PID of the ones being watched. Parsers here are OS-agnostic and tested
// everywhere; the *_linux/darwin/windows files call the OS.

// ServiceStatus is a service's state and main process (PID 0 = none/unknown).
type ServiceStatus struct {
	State string
	PID   int
}

// ServiceWatcher is implemented by platforms that can watch services.
type ServiceWatcher interface {
	// ServiceStates reports every named service; one that doesn't exist is ServiceRemoved.
	ServiceStates(ctx context.Context, names []string) (map[string]ServiceStatus, error)
	// ProcessCPU is the CPU time a process used so far (false: unknown).
	ProcessCPU(ctx context.Context, pid int) (time.Duration, bool)
}

// statesFor picks the named services out of a full listing.
func statesFor(all map[string]ServiceStatus, names []string) map[string]ServiceStatus {
	out := make(map[string]ServiceStatus, len(names))
	for _, n := range names {
		if s, ok := all[n]; ok {
			out[n] = s
		} else {
			out[n] = ServiceStatus{State: protocol.ServiceRemoved}
		}
	}
	return out
}

func sortServices(list []protocol.ServiceInfo) []protocol.ServiceInfo {
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	return list
}

// ---- systemd ----

// SystemdState maps a unit's LoadState/ActiveState/SubState to a service state.
func SystemdState(load, active, sub string) string {
	if load == "not-found" || load == "masked" && active == "inactive" {
		return protocol.ServiceRemoved
	}
	switch active {
	case "active", "reloading":
		return protocol.ServiceRunning // includes oneshot units that ran ("exited")
	case "activating":
		return protocol.ServiceStarting
	case "deactivating":
		return protocol.ServiceStopping
	case "failed":
		return protocol.ServiceFailed
	}
	return protocol.ServiceStopped
}

// ParseSystemctlUnits parses `systemctl list-units --type=service --all
// --no-legend --no-pager --plain`: UNIT LOAD ACTIVE SUB DESCRIPTION…
func ParseSystemctlUnits(out []byte) []protocol.ServiceInfo {
	var list []protocol.ServiceInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(strings.TrimLeft(sc.Text(), "●* "))
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") || f[1] == "not-found" {
			continue // not-found: only referenced by another unit, not installed
		}
		list = append(list, protocol.ServiceInfo{Name: f[0], DisplayName: strings.Join(f[4:], " "), State: SystemdState(f[1], f[2], f[3])})
	}
	return sortServices(list)
}

// ParseSystemctlShow parses `systemctl show -p Id,LoadState,ActiveState,SubState,MainPID -- units…`:
// one Key=Value block per unit, blocks separated by a blank line, in the
// order the units were given (Id may differ from the name given, e.g. an alias).
func ParseSystemctlShow(out []byte, names []string) map[string]ServiceStatus {
	res := map[string]ServiceStatus{}
	blocks := strings.Split(strings.TrimSpace(string(out)), "\n\n")
	for i, b := range blocks {
		if i >= len(names) || strings.TrimSpace(b) == "" {
			break
		}
		kv := map[string]string{}
		for _, line := range strings.Split(b, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				kv[k] = v
			}
		}
		pid, _ := strconv.Atoi(kv["MainPID"])
		res[names[i]] = ServiceStatus{State: SystemdState(kv["LoadState"], kv["ActiveState"], kv["SubState"]), PID: pid}
	}
	return statesFor(res, names)
}

// ---- OpenRC ----

// ParseRCStatus parses `rc-status --servicelist` (" sshd  [ started ]").
func ParseRCStatus(out []byte) map[string]ServiceStatus {
	res := map[string]ServiceStatus{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		open, close := strings.LastIndex(line, "["), strings.LastIndex(line, "]")
		if open < 0 || close < open {
			continue
		}
		name := strings.TrimSpace(line[:open])
		if name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		st := protocol.ServiceStopped
		switch strings.TrimSpace(line[open+1 : close]) {
		case "started":
			st = protocol.ServiceRunning
		case "starting":
			st = protocol.ServiceStarting
		case "stopping":
			st = protocol.ServiceStopping
		case "crashed", "failed":
			st = protocol.ServiceFailed
		}
		res[name] = ServiceStatus{State: st}
	}
	return res
}

// ---- launchd ----

// ParseLaunchctlList parses `launchctl list`: "PID\tStatus\tLabel" (PID "-"
// when not running; Status is the last exit status, negative for a signal).
func ParseLaunchctlList(out []byte) map[string]ServiceStatus {
	res := map[string]ServiceStatus{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 3 || f[2] == "Label" {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		switch {
		case err == nil && pid > 0:
			res[f[2]] = ServiceStatus{State: protocol.ServiceRunning, PID: pid}
		case f[1] != "0" && f[1] != "-":
			res[f[2]] = ServiceStatus{State: protocol.ServiceFailed}
		default:
			res[f[2]] = ServiceStatus{State: protocol.ServiceStopped}
		}
	}
	return res
}

func infoList(m map[string]ServiceStatus) []protocol.ServiceInfo {
	list := make([]protocol.ServiceInfo, 0, len(m))
	for n, s := range m {
		list = append(list, protocol.ServiceInfo{Name: n, State: s.State})
	}
	return sortServices(list)
}

// ---- process CPU time ----

// ParseProcStatCPU returns utime+stime (clock ticks) from /proc/PID/stat.
func ParseProcStatCPU(stat []byte) (int64, bool) {
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(stat[i+1:]))
	// After ")": state(3) ppid(4) … utime(14) stime(15) → indexes 11, 12.
	if len(f) < 13 {
		return 0, false
	}
	u, err1 := strconv.ParseInt(f[11], 10, 64)
	s, err2 := strconv.ParseInt(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return u + s, true
}

// ParsePsTime parses `ps -o time=` ("[[DD-]HH:]MM:SS[.ss]").
func ParsePsTime(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	var days int64
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.ParseInt(d, 10, 64)
		if err != nil {
			return 0, false
		}
		days, s = n, rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(parts[len(parts)-1], 64)
	if err != nil {
		return 0, false
	}
	total := secs
	mult := 60.0
	for i := len(parts) - 2; i >= 0; i-- {
		n, err := strconv.ParseInt(parts[i], 10, 64)
		if err != nil {
			return 0, false
		}
		total += float64(n) * mult
		mult *= 60
	}
	total += float64(days) * 86400
	return time.Duration(total * float64(time.Second)), true
}
