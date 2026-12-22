package platform

import (
	"bufio"
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Load averages and disk I/O for the heartbeat (SPEC §29). Parsers are
// OS-agnostic so they're tested everywhere.

// ParseLoadAvg reads the first three fields of /proc/loadavg.
func ParseLoadAvg(s string) (l1, l5, l15 float64, ok bool) {
	f := strings.Fields(s)
	if len(f) < 3 {
		return 0, 0, 0, false
	}
	var v [3]float64
	for i := range v {
		x, err := strconv.ParseFloat(f[i], 64)
		if err != nil || x < 0 {
			return 0, 0, 0, false
		}
		v[i] = x
	}
	return v[0], v[1], v[2], true
}

// DiskCounters: one disk's cumulative I/O since it attached (or boot).
type DiskCounters struct {
	ID                    string
	ReadBytes, WriteBytes uint64
	ReadOps, WriteOps     uint64
}

// virtualDisk: block devices that aren't physical disks, or that sit on top
// of others (device mapper, software RAID) and would count their I/O twice.
var virtualDisk = regexp.MustCompile(`^(loop|ram|zram|dm-|md|sr|fd|nbd|zd|drbd)\d*`)

// partition: a partition of a whole disk (sda1, vdb2, nvme0n1p3, mmcblk0p1).
var partition = regexp.MustCompile(`^((sd|vd|xvd|hd)[a-z]+\d+|(nvme\d+n\d+|mmcblk\d+|nbd\d+)p\d+)$`)

// nvme multipath controller paths (nvme0c0n1) duplicate the namespace's I/O.
var nvmePath = regexp.MustCompile(`^nvme\d+c\d+n\d+$`)

// IsWholeDisk says whether a /proc/diskstats name is a physical whole disk.
// blockDevs, when not nil, is the list in /sys/block (no partitions there).
func IsWholeDisk(name string, blockDevs map[string]bool) bool {
	if virtualDisk.MatchString(name) || nvmePath.MatchString(name) {
		return false
	}
	if blockDevs != nil {
		return blockDevs[name]
	}
	return !partition.MatchString(name)
}

// ParseDiskStats reads /proc/diskstats: whole physical disks only.
// Sectors there are always 512 bytes, whatever the disk's own size.
func ParseDiskStats(b []byte, blockDevs map[string]bool) []DiskCounters {
	var out []DiskCounters
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// major minor name reads merged sectors ms writes merged sectors ms ...
		if len(f) < 10 || !IsWholeDisk(f[2], blockDevs) {
			continue
		}
		var v [7]uint64
		ok := true
		for i, col := range []int{3, 5, 7, 9} {
			n, err := strconv.ParseUint(f[col], 10, 64)
			if err != nil {
				ok = false
				break
			}
			v[i] = n
		}
		if !ok {
			continue
		}
		out = append(out, DiskCounters{ID: f[2], ReadOps: v[0], ReadBytes: v[1] * 512, WriteOps: v[2], WriteBytes: v[3] * 512})
	}
	return out
}

// DiskIOBetween turns two readings taken dt seconds apart into rates summed
// over the disks in both. A disk whose counters went backwards (it was
// re-attached) or that just appeared adds nothing for this interval. Nil
// when no disk was in both readings or no time passed.
func DiskIOBetween(prev, cur []DiskCounters, dt float64) *protocol.DiskIO {
	if dt <= 0 || len(prev) == 0 || len(cur) == 0 {
		return nil
	}
	old := make(map[string]DiskCounters, len(prev))
	for _, d := range prev {
		old[d.ID] = d
	}
	var rb, wb, ro, wo uint64
	matched := false
	for _, d := range cur {
		p, ok := old[d.ID]
		if !ok || d.ReadBytes < p.ReadBytes || d.WriteBytes < p.WriteBytes || d.ReadOps < p.ReadOps || d.WriteOps < p.WriteOps {
			continue
		}
		matched = true
		rb += d.ReadBytes - p.ReadBytes
		wb += d.WriteBytes - p.WriteBytes
		ro += d.ReadOps - p.ReadOps
		wo += d.WriteOps - p.WriteOps
	}
	if !matched {
		return nil
	}
	rate := func(v uint64) float64 { return roundRate(float64(v) / dt) }
	rops, wops := rate(ro), rate(wo)
	return &protocol.DiskIO{ReadBytesPerSec: rate(rb), WriteBytesPerSec: rate(wb), ReadOpsPerSec: &rops, WriteOpsPerSec: &wops}
}

// roundRate keeps one decimal: rates are estimates, and it keeps heartbeats short.
func roundRate(v float64) float64 {
	return float64(int64(v*10+0.5)) / 10
}
