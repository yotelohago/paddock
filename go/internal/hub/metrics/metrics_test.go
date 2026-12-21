package metrics

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestRowFromHeartbeat(t *testing.T) {
	at := time.Date(2026, 12, 20, 10, 0, 42, 0, time.UTC)
	io, cached := 2.0, uint64(25)
	r, ok := Row("m", at, protocol.Heartbeat{CPU: &protocol.CPUUsage{UsedPercent: 40, IOWait: &io},
		Memory: &protocol.MemoryUsage{TotalBytes: 100, UsedBytes: 60, CachedBytes: &cached},
		Disks:  []protocol.DiskUsage{{Mount: "/data", TotalBytes: 10, FreeBytes: 0}, {Mount: "/", TotalBytes: 100, FreeBytes: 90}}})
	if !ok || !r.Minute.Equal(at.Truncate(time.Minute)) || r.CPU != 40 || r.IOWaitN != 1 || r.Mem != 60 || r.Cache != 25 || r.Disk != 10 || r.StealN != 0 {
		t.Fatalf("%+v", r)
	}
	if _, ok := Row("m", at, protocol.Heartbeat{}); ok {
		t.Fatal("an older agent's heartbeat writes nothing")
	}
}

func TestAverageIntoSteps(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	rows := []store.MetricMinute{
		{Minute: t0, CPUN: 2, CPU: 60, MemN: 2, Mem: 100},                         // avg cpu 30, mem 50
		{Minute: t0.Add(time.Minute), CPUN: 1, CPU: 50, MemN: 1, Mem: 70},         // same 5-min step
		{Minute: t0.Add(6 * time.Minute), MemN: 1, Mem: 40, DiskN: 1, Disk: 12.5}, // next step, no CPU
	}
	p := Average(rows, 5*time.Minute)
	if len(p) != 2 || !p[0].At.Equal(t0) || *p[0].CPU != 110.0/3 || *p[0].Memory != 170.0/3 || p[0].Disk != nil {
		t.Fatalf("%+v", p)
	}
	if p[1].CPU != nil || *p[1].Memory != 40 || *p[1].Disk != 12.5 || !p[1].At.Equal(t0.Add(5*time.Minute)) {
		t.Fatalf("%+v", p[1])
	}
	if Step(6) != time.Minute || Step(24) != 5*time.Minute || Step(720) != 2*time.Hour {
		t.Fatal("steps")
	}
	if got := Average(nil, time.Minute); got == nil || len(got) != 0 {
		t.Fatal("empty history is an empty list, not null")
	}
}
