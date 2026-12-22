package platform

import (
	"bufio"
	"bytes"
	"sort"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Machine metrics for the heartbeat (SPEC §29). Everything here must be
// cheap: it runs every heartbeat and never waits on network filesystems.

// CPUTimes is cumulative CPU time per state since boot, in any unit. Has*
// says which states the OS reports separately.
type CPUTimes struct {
	User, Nice, System, Idle, IOWait, IRQ, Steal uint64
	HasNice, HasIOWait, HasIRQ, HasSteal         bool
}

func (t CPUTimes) total() uint64 {
	return t.User + t.Nice + t.System + t.Idle + t.IOWait + t.IRQ + t.Steal
}

// Metrics is one reading; CPU becomes a percentage only between two readings.
type Metrics struct {
	CPU    CPUTimes
	CPUOK  bool
	Memory *protocol.MemoryUsage
	Disks  []protocol.DiskUsage
	// DiskIO: cumulative counters per physical disk (rates come from two readings).
	DiskIO   []DiskCounters
	DiskIOOK bool
}

// CPUUsageBetween turns two readings into percentages of the time between
// them; nil when the counters went backwards or nothing elapsed.
func CPUUsageBetween(prev, cur CPUTimes) *protocol.CPUUsage {
	pt, ct := prev.total(), cur.total()
	if ct <= pt {
		return nil
	}
	span := float64(ct - pt)
	pct := func(a, b uint64) float64 {
		if b < a {
			return 0
		}
		return min(100, float64(b-a)*100/span)
	}
	opt := func(has bool, a, b uint64) *float64 {
		if !has {
			return nil
		}
		v := pct(a, b)
		return &v
	}
	if cur.User < prev.User || cur.System < prev.System || cur.Idle < prev.Idle {
		return nil
	}
	user, system, idle := pct(prev.User, cur.User), pct(prev.System, cur.System), pct(prev.Idle, cur.Idle)
	u := &protocol.CPUUsage{User: &user, System: &system, Idle: &idle,
		Nice: opt(cur.HasNice, prev.Nice, cur.Nice), IOWait: opt(cur.HasIOWait, prev.IOWait, cur.IOWait),
		IRQ: opt(cur.HasIRQ, prev.IRQ, cur.IRQ), Steal: opt(cur.HasSteal, prev.Steal, cur.Steal)}
	// Used = everything but idle and I/O wait (waiting isn't working).
	used := 100 - idle
	if u.IOWait != nil {
		used -= *u.IOWait
	}
	u.UsedPercent = min(100, max(0, used))
	return u
}

// ParseCPUTimes reads the aggregate "cpu" line of /proc/stat.
func ParseCPUTimes(b []byte) (CPUTimes, bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		v := make([]uint64, 8) // user nice system idle iowait irq softirq steal
		for i := 0; i < 8 && i+1 < len(f); i++ {
			n, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				return CPUTimes{}, false
			}
			v[i] = n
		}
		n := len(f) - 1
		return CPUTimes{User: v[0], Nice: v[1], System: v[2], Idle: v[3], IOWait: v[4], IRQ: v[5] + v[6], Steal: v[7],
			HasNice: true, HasIOWait: n >= 5, HasIRQ: n >= 7, HasSteal: n >= 8}, true
	}
	return CPUTimes{}, false
}

// MemoryFromMeminfo reads /proc/meminfo values (bytes, as ParseMeminfo returns them).
// Used is total - MemAvailable, as free(1) and most monitors count it.
func MemoryFromMeminfo(m map[string]int64) *protocol.MemoryUsage {
	total, avail := m["MemTotal"], m["MemAvailable"]
	if total <= 0 || avail < 0 || avail > total {
		return nil
	}
	b := func(v int64) uint64 { return uint64(max(v, 0)) }
	u := &protocol.MemoryUsage{TotalBytes: b(total), UsedBytes: b(total - avail)}
	cached, free := b(m["Cached"]+m["Buffers"]+m["SReclaimable"]), b(m["MemFree"])
	u.CachedBytes, u.FreeBytes = &cached, &free
	if st, ok := m["SwapTotal"]; ok && st > 0 {
		t, used := b(st), b(st-m["SwapFree"])
		u.SwapTotalBytes, u.SwapUsedBytes = &t, &used
	}
	return u
}

// SortDisks puts the system disk ("/") first, the rest by mount, and caps the list.
func SortDisks(d []protocol.DiskUsage) []protocol.DiskUsage {
	sort.SliceStable(d, func(i, j int) bool {
		if (d[i].Mount == "/") != (d[j].Mount == "/") {
			return d[i].Mount == "/"
		}
		return d[i].Mount < d[j].Mount
	})
	if len(d) > protocol.MaxDisks {
		d = d[:protocol.MaxDisks]
	}
	return d
}

// DiskList converts heartbeat disks to the inventory's shape.
func DiskList(d []protocol.DiskUsage) []protocol.Disk {
	out := make([]protocol.Disk, 0, len(d))
	for _, x := range d {
		out = append(out, protocol.Disk{Mount: x.Mount, TotalBytes: x.TotalBytes, FreeBytes: x.FreeBytes})
	}
	return out
}
