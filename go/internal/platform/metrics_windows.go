//go:build windows

package platform

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ReadMetrics reads CPU times, memory and local disks.
func ReadMetrics() Metrics {
	var m Metrics
	var i, k, u windows.Filetime
	if r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u))); r != 0 {
		ft := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
		idle, kernel, user := ft(i), ft(k), ft(u)
		if kernel >= idle { // kernel time includes idle time
			m.CPU = CPUTimes{User: user, System: kernel - idle, Idle: idle}
			m.CPUOK = true
		}
	}
	if s, ok := memoryStatus(); ok && s.TotalPhys > 0 && s.AvailPhys <= s.TotalPhys {
		free := s.AvailPhys
		mem := &protocol.MemoryUsage{TotalBytes: s.TotalPhys, UsedBytes: s.TotalPhys - s.AvailPhys, FreeBytes: &free}
		// The commit limit includes physical memory; what's above it is the page file.
		if s.TotalPageFile > s.TotalPhys && s.AvailPageFile <= s.TotalPageFile {
			st := s.TotalPageFile - s.TotalPhys
			committed, inRAM := s.TotalPageFile-s.AvailPageFile, s.TotalPhys-s.AvailPhys
			var su uint64
			if committed > inRAM {
				su = min(committed-inRAM, st)
			}
			mem.SwapTotalBytes, mem.SwapUsedBytes = &st, &su
		}
		m.Memory = mem
	}
	m.Disks, _ = localDisks()
	m.DiskIO, m.DiskIOOK = DiskIOCounters()
	return m
}
