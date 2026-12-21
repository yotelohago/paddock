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
		Disks:  []protocol.DiskUsage{{Mount: "/", TotalBytes: 100, FreeBytes: 50}}})
	v := protocol.Machine{ID: "m1"}
	Loader{Services: &tr}.Decorate(&v)
	if v.CPU == nil || v.CPU.UsedPercent != 42 || v.Memory == nil || v.Memory.UsedBytes != 4 || len(v.Disks) != 1 {
		t.Fatalf("%+v", v)
	}
	// An older agent (no metrics, no watched things): nothing is kept.
	tr.Update("m1", protocol.Heartbeat{Seq: 2, SampledAt: time.Now()})
	w := protocol.Machine{ID: "m1"}
	Loader{Services: &tr}.Decorate(&w)
	if w.CPU != nil || w.Memory != nil || w.Disks != nil {
		t.Fatalf("%+v", w)
	}
}
