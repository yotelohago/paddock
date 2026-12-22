//go:build darwin

package platform

/*
#include "traffic_darwin.h"
*/
import "C"

import (
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ReadMetrics reads CPU times, memory and local disks.
func ReadMetrics() Metrics {
	var m Metrics
	var user, sys, nice, idle C.uint64_t
	if C.paddock_cpu_states(&user, &sys, &nice, &idle) == 0 {
		m.CPU = CPUTimes{User: uint64(user), System: uint64(sys), Nice: uint64(nice), Idle: uint64(idle), HasNice: true}
		m.CPUOK = true
	}
	var total, used, cached, free, swapTotal, swapUsed C.uint64_t
	if C.paddock_memory(&total, &used, &cached, &free, &swapTotal, &swapUsed) == 0 {
		c, f := uint64(cached), uint64(free)
		u := &protocol.MemoryUsage{TotalBytes: uint64(total), UsedBytes: uint64(used), CachedBytes: &c, FreeBytes: &f}
		if uint64(swapTotal) != ^uint64(0) {
			st, su := uint64(swapTotal), uint64(swapUsed)
			u.SwapTotalBytes, u.SwapUsedBytes = &st, &su
		}
		m.Memory = u
	}
	m.Disks = LocalDisks()
	m.DiskIO, m.DiskIOOK = DiskIOCounters()
	return m
}

// LocalDisks lists "/" and the local volumes under /Volumes (getfsstat with
// MNT_NOWAIT: never waits on a hung network mount).
func LocalDisks() []protocol.DiskUsage {
	all, err := mounts()
	if err != nil {
		return nil
	}
	var out []protocol.DiskUsage
	for _, st := range all {
		mount := cStr(st.Mntonname[:])
		const mntLocal = 0x00001000
		if st.Flags&mntLocal == 0 || (mount != "/" && !strings.HasPrefix(mount, "/Volumes/")) {
			continue
		}
		total, free, err := statfsSize(mount)
		if err != nil {
			continue
		}
		out = append(out, protocol.DiskUsage{Mount: mount, FSType: cStr(st.Fstypename[:]), TotalBytes: total, FreeBytes: free})
	}
	return SortDisks(out)
}
