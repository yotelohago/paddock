//go:build linux

package platform

import "os"

// DiskIOCounters reads /proc/diskstats, keeping whole physical disks (the
// names in /sys/block, which lists no partitions, when it's readable).
func DiskIOCounters() ([]DiskCounters, bool) {
	b, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return nil, false
	}
	var devs map[string]bool
	if ents, err := os.ReadDir("/sys/block"); err == nil && len(ents) > 0 {
		devs = make(map[string]bool, len(ents))
		for _, e := range ents {
			devs[e.Name()] = true
		}
	}
	return ParseDiskStats(b, devs), true
}
