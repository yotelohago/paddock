package platform

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"time"
)

// Process list (SPEC §29 step 2). One reading per process; the agent turns
// two readings into CPU percentages.

// Proc is one process as the OS reports it.
type Proc struct {
	PID, PPID int
	Name      string
	Command   string // path and arguments (Windows: path only)
	User      string
	State     string // protocol.Proc* values
	CPUTime   time.Duration
	MemBytes  uint64
	Threads   int
	StartedAt time.Time // zero when unknown
}

// ProcKey tells a process from a later one that reused its PID.
func (p Proc) Key() string {
	return strconv.Itoa(p.PID) + "@" + strconv.FormatInt(p.StartedAt.Unix(), 10)
}

// LinuxState maps /proc/<pid>/stat states.
func LinuxState(c byte) string {
	switch c {
	case 'R':
		return "running"
	case 'S', 'D':
		return "sleeping"
	case 'I':
		return "idle"
	case 'T', 't':
		return "stopped"
	case 'Z', 'X':
		return "zombie"
	}
	return "other"
}

// ProcStat is what /proc/<pid>/stat holds that the list needs.
type ProcStat struct {
	Name         string
	State        byte
	PPID         int
	UTime, STime uint64 // clock ticks
	Threads      int
	StartTicks   uint64 // since boot
	RSSPages     int64
}

// ParseProcStat parses /proc/<pid>/stat. The name is in parentheses and may
// itself contain spaces and parentheses, so fields are counted from the last ")".
func ParseProcStat(b []byte) (ProcStat, bool) {
	s := string(b)
	open, close := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 0 || close < open {
		return ProcStat{}, false
	}
	f := strings.Fields(s[close+1:])
	// f[0] = state (field 3); field N is f[N-3].
	if len(f) < 22 {
		return ProcStat{}, false
	}
	n := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v }
	rss, _ := strconv.ParseInt(f[21], 10, 64)
	return ProcStat{Name: s[open+1 : close], State: f[0][0], PPID: int(n(1)), UTime: n(11), STime: n(12),
		Threads: int(n(17)), StartTicks: n(19), RSSPages: rss}, true
}

// ParseUID reads the real UID from /proc/<pid>/status.
func ParseUID(b []byte) (int, bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "Uid:"); ok {
			f := strings.Fields(v)
			if len(f) > 0 {
				n, err := strconv.Atoi(f[0])
				return n, err == nil
			}
		}
	}
	return 0, false
}

// UserNames maps UIDs to names from /etc/passwd (every account).
func UserNames(b []byte) map[int]string {
	out := map[int]string{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			if _, dup := out[uid]; !dup {
				out[uid] = f[0]
			}
		}
	}
	return out
}

// Cmdline turns NUL-separated arguments into one line, capped.
func Cmdline(b []byte, max int) string {
	s := strings.TrimRight(strings.ReplaceAll(string(b), "\x00", " "), " ")
	return Truncate(s, max)
}

// Truncate cuts s to at most max bytes on a rune boundary.
func Truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && max < len(s) && s[max]&0xC0 == 0x80 {
		max--
	}
	return s[:max]
}
