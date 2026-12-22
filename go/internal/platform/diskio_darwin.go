//go:build darwin

package platform

/*
#include "darwin.h"
*/
import "C"

import "strconv"

const maxDarwinDisks = 64

// DiskIOCounters reads the I/O statistics of every physical disk driver
// (what iostat shows; no root or TCC permission needed).
func DiskIOCounters() ([]DiskCounters, bool) {
	var buf [maxDarwinDisks]C.paddock_diskio
	n := int(C.paddock_disk_io(&buf[0], maxDarwinDisks))
	if n < 0 {
		return nil, false
	}
	out := make([]DiskCounters, 0, n)
	for _, d := range buf[:n] {
		out = append(out, DiskCounters{ID: strconv.FormatUint(uint64(d.id), 10),
			ReadBytes: uint64(d.read_bytes), WriteBytes: uint64(d.write_bytes), ReadOps: uint64(d.read_ops), WriteOps: uint64(d.write_ops)})
	}
	return out, true
}
