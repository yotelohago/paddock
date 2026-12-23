package views

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/svcstate"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestDecorateAddsLatestMetrics(t *testing.T) {
	var tr svcstate.Tracker
	tr.Update("m1", protocol.Heartbeat{Seq: 1, SampledAt: time.Now(),
		CPU:    &protocol.CPUUsage{UsedPercent: 42},
		Memory: &protocol.MemoryUsage{TotalBytes: 10, UsedBytes: 4},
		Disks:  []protocol.DiskUsage{{Mount: "/", TotalBytes: 100, FreeBytes: 50}},
		Load5:  ptr(0.9), Load15: ptr(0.7),
		DiskIO: &protocol.DiskIO{ReadBytesPerSec: 1024, WriteBytesPerSec: 2048}})
	v := protocol.Machine{ID: "m1"}
	Loader{Services: &tr}.Decorate(&v)
	if v.CPU == nil || v.CPU.UsedPercent != 42 || v.Memory == nil || v.Memory.UsedBytes != 4 || len(v.Disks) != 1 {
		t.Fatalf("%+v", v)
	}
	if v.Load5 == nil || *v.Load5 != 0.9 || v.Load15 == nil || *v.Load15 != 0.7 || v.DiskIO == nil || v.DiskIO.WriteBytesPerSec != 2048 {
		t.Fatalf("load %v %v, disk I/O %+v", v.Load5, v.Load15, v.DiskIO)
	}
	// An older agent (no metrics, no watched things): nothing is kept.
	tr.Update("m1", protocol.Heartbeat{Seq: 2, SampledAt: time.Now()})
	w := protocol.Machine{ID: "m1"}
	Loader{Services: &tr}.Decorate(&w)
	if w.CPU != nil || w.Memory != nil || w.Disks != nil || w.Load5 != nil || w.DiskIO != nil {
		t.Fatalf("%+v", w)
	}
}

func ptr(v float64) *float64 { return &v }

func TestDecorateAddsNoSleepAndAutoRestart(t *testing.T) {
	var tr svcstate.Tracker
	tr.Update("m1", protocol.Heartbeat{Seq: 1, SampledAt: time.Now(), NoSleep: &protocol.NoSleepStatus{Supported: true,
		AutoRestart: &protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}}})
	v := protocol.Machine{ID: "m1"}
	Loader{Services: &tr}.Decorate(&v)
	if v.NoSleep == nil || v.NoSleep.AutoRestart == nil || v.NoSleep.AutoRestart.Reason != protocol.AutoRestartFirmware {
		t.Fatalf("%+v", v.NoSleep)
	}
}
