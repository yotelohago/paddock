//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// clkTck: USER_HZ, 100 on every Linux the agent supports.
const clkTck = 100

// Processes reads every process from /proc.
func Processes() ([]Proc, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var boot time.Time
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		boot = parseBootTime(b)
	}
	users := UserNames([]byte(readTrim("/etc/passwd")))
	page := uint64(os.Getpagesize())
	out := make([]Proc, 0, len(ents))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		dir := filepath.Join("/proc", e.Name())
		b, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue // gone already
		}
		st, ok := ParseProcStat(b)
		if !ok {
			continue
		}
		p := Proc{PID: pid, PPID: st.PPID, Name: st.Name, State: LinuxState(st.State), Threads: st.Threads,
			CPUTime: time.Duration(st.UTime+st.STime) * time.Second / clkTck, MemBytes: uint64(max(st.RSSPages, 0)) * page}
		if !boot.IsZero() {
			p.StartedAt = boot.Add(time.Duration(st.StartTicks) * time.Second / clkTck).Truncate(time.Second)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil && len(b) > 0 {
			p.Command = Cmdline(b, protocol.MaxProcessCmdLen)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
			if uid, ok := ParseUID(b); ok {
				if n, ok := users[uid]; ok {
					p.User = n
				} else {
					p.User = strconv.Itoa(uid)
				}
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func parseBootTime(b []byte) time.Time {
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

const ProcStateFromCPU = false
