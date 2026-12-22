//go:build windows

package platform

// DiskIOCounters: not read on Windows yet (it would need the disk
// performance counters, IOCTL_DISK_PERFORMANCE or PDH); heartbeats omit diskIO.
func DiskIOCounters() ([]DiskCounters, bool) { return nil, false }
