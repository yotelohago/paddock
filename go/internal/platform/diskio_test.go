package platform

import (
	"os"
	"testing"
)

func TestParseLoadAvg(t *testing.T) {
	l1, l5, l15, ok := ParseLoadAvg("1.37 0.92 0.48 2/431 12345\n")
	if !ok || l1 != 1.37 || l5 != 0.92 || l15 != 0.48 {
		t.Fatalf("got %v %v %v %v", l1, l5, l15, ok)
	}
	for _, bad := range []string{"", "1.0 2.0", "1.0 x 3.0 1/2 3", "-1 0 0 1/1 1"} {
		if _, _, _, ok := ParseLoadAvg(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestParseDiskStats(t *testing.T) {
	b, err := os.ReadFile("testdata/diskstats")
	if err != nil {
		t.Fatal(err)
	}
	// Without /sys/block: the name rules alone.
	got := ParseDiskStats(b, nil)
	want := []DiskCounters{
		{ID: "sda", ReadOps: 51286, ReadBytes: 4321482 * 512, WriteOps: 104860, WriteBytes: 5418456 * 512},
		{ID: "nvme0n1", ReadOps: 1200, ReadBytes: 96000 * 512, WriteOps: 800, WriteBytes: 64000 * 512},
		{ID: "mmcblk0", ReadOps: 300, ReadBytes: 4800 * 512, WriteOps: 200, WriteBytes: 3200 * 512},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// With /sys/block: only listed devices count (and never virtual ones).
	got = ParseDiskStats(b, map[string]bool{"sda": true, "loop0": true, "dm-0": true, "nvme0n1": true})
	if len(got) != 2 || got[0].ID != "sda" || got[1].ID != "nvme0n1" {
		t.Fatalf("with sysfs: %+v", got)
	}
	// Short and malformed lines are skipped.
	if got := ParseDiskStats([]byte("8 0 sda 1 2\n8 16 sdb x 0 1 0 2 0 3 0\n"), nil); len(got) != 0 {
		t.Fatalf("malformed: %+v", got)
	}
}

func TestIsWholeDisk(t *testing.T) {
	for name, want := range map[string]bool{
		"sda": true, "sdab": true, "vda": true, "xvda": true, "nvme0n1": true, "mmcblk0": true, "hdb": true,
		"sda1": false, "vdb2": false, "xvda1": false, "nvme0n1p3": false, "mmcblk0p1": false,
		"loop7": false, "ram0": false, "zram0": false, "dm-3": false, "md127": false, "sr0": false, "nbd0": false, "nvme0c0n1": false,
	} {
		if got := IsWholeDisk(name, nil); got != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestDiskIOBetween(t *testing.T) {
	prev := []DiskCounters{
		{ID: "sda", ReadBytes: 1000, WriteBytes: 2000, ReadOps: 10, WriteOps: 20},
		{ID: "sdb", ReadBytes: 500, WriteBytes: 500, ReadOps: 5, WriteOps: 5},
		{ID: "gone", ReadBytes: 1, WriteBytes: 1},
	}
	cur := []DiskCounters{
		{ID: "sda", ReadBytes: 3000, WriteBytes: 2000, ReadOps: 30, WriteOps: 24},
		{ID: "sdb", ReadBytes: 100, WriteBytes: 900, ReadOps: 6, WriteOps: 6}, // went back: re-attached
		{ID: "new", ReadBytes: 1 << 40, WriteBytes: 1 << 40},                  // no previous reading
	}
	r := DiskIOBetween(prev, cur, 2)
	if r == nil || r.ReadBytesPerSec != 1000 || r.WriteBytesPerSec != 0 || *r.ReadOpsPerSec != 10 || *r.WriteOpsPerSec != 2 {
		t.Fatalf("got %+v", r)
	}
	r = DiskIOBetween([]DiskCounters{{ID: "a", ReadBytes: 0, WriteBytes: 0, ReadOps: 0, WriteOps: 0}},
		[]DiskCounters{{ID: "a", ReadBytes: 1000, WriteBytes: 333, ReadOps: 3, WriteOps: 1}}, 3)
	if r.ReadBytesPerSec != 333.3 || r.WriteBytesPerSec != 111 || *r.ReadOpsPerSec != 1 || *r.WriteOpsPerSec != 0.3 {
		t.Fatalf("rounding: %+v", r)
	}
	if DiskIOBetween(prev, cur, 0) != nil || DiskIOBetween(nil, cur, 1) != nil || DiskIOBetween(prev, []DiskCounters{{ID: "x"}}, 1) != nil {
		t.Fatal("want nil without time, a previous reading or a common disk")
	}
}

func TestDiskIOCountersHere(t *testing.T) {
	d, ok := DiskIOCounters()
	if !ok {
		t.Skip("no disk I/O counters on this OS")
	}
	if len(d) == 0 {
		t.Skip("no physical disks visible (container?)")
	}
	for _, x := range d {
		if x.ID == "" {
			t.Fatalf("disk without an ID: %+v", x)
		}
	}
	t.Logf("%d disks, first %+v", len(d), d[0])
}
