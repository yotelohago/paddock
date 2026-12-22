//go:build linux

package platform

import (
	"os"
	"strings"
	"syscall"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ReadMetrics reads CPU times, memory and local disks.
func ReadMetrics() Metrics {
	var m Metrics
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		m.CPU, m.CPUOK = ParseCPUTimes(b)
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		m.Memory = MemoryFromMeminfo(ParseMeminfo(b))
	}
	m.Disks = LocalDisks()
	m.DiskIO, m.DiskIOOK = DiskIOCounters()
	return m
}

// LocalDisks lists real filesystems (no network, pseudo, /boot or snap mounts).
func LocalDisks() []protocol.DiskUsage {
	var out []protocol.DiskUsage
	seen := map[string]bool{}
	for _, line := range strings.Split(readTrim("/proc/mounts"), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !realFS[f[2]] || seen[f[0]] || strings.HasPrefix(f[1], "/boot") || strings.HasPrefix(f[1], "/snap") {
			continue
		}
		seen[f[0]] = true
		var st syscall.Statfs_t
		if syscall.Statfs(f[1], &st) != nil {
			continue
		}
		out = append(out, protocol.DiskUsage{Mount: f[1], FSType: f[2], TotalBytes: int64(st.Blocks) * int64(st.Bsize), FreeBytes: int64(st.Bavail) * int64(st.Bsize)})
	}
	return SortDisks(out)
}
