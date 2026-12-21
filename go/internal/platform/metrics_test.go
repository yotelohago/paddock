package platform

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestCPUUsageBetween(t *testing.T) {
	prev := CPUTimes{User: 100, System: 50, Idle: 800, IOWait: 50, Steal: 0, HasIOWait: true, HasSteal: true}
	cur := CPUTimes{User: 160, System: 70, Idle: 900, IOWait: 70, Steal: 0, HasIOWait: true, HasSteal: true}
	u := CPUUsageBetween(prev, cur) // 200 ticks: user 60, system 20, idle 100, iowait 20
	if u == nil {
		t.Fatal("nil")
	}
	if *u.User != 30 || *u.System != 10 || *u.Idle != 50 || *u.IOWait != 10 || *u.Steal != 0 {
		t.Fatalf("%+v", u)
	}
	if u.UsedPercent != 40 { // not idle, not waiting
		t.Fatalf("used %v", u.UsedPercent)
	}
	if u.Nice != nil || u.IRQ != nil {
		t.Fatal("unreported states must be nil")
	}
	if CPUUsageBetween(cur, cur) != nil || CPUUsageBetween(cur, prev) != nil {
		t.Fatal("no elapsed time or a reset must give nil")
	}
}

func TestParseCPUTimes(t *testing.T) {
	stat := []byte("cpu  4705 356 584 3699176 23060 0 277 0 0 0\ncpu0 1393 280 234 925000 5000 0 100 0 0 0\nintr 1\n")
	c, ok := ParseCPUTimes(stat)
	if !ok || c.User != 4705 || c.Nice != 356 || c.System != 584 || c.Idle != 3699176 || c.IOWait != 23060 || c.IRQ != 277 || c.Steal != 0 {
		t.Fatalf("%+v %v", c, ok)
	}
	if !c.HasIOWait || !c.HasIRQ || !c.HasSteal {
		t.Fatal("a modern kernel reports every state")
	}
	if _, ok := ParseCPUTimes([]byte("cpu0 1 2 3 4\n")); ok {
		t.Fatal("only the aggregate line counts")
	}
}

func TestMemoryFromMeminfo(t *testing.T) {
	m := ParseMeminfo([]byte("MemTotal: 8000000 kB\nMemFree: 1000000 kB\nMemAvailable: 5000000 kB\nBuffers: 100000 kB\nCached: 2000000 kB\nSReclaimable: 300000 kB\nSwapTotal: 2000000 kB\nSwapFree: 1500000 kB\n"))
	u := MemoryFromMeminfo(m)
	if u == nil || u.TotalBytes != 8000000*1024 || u.UsedBytes != 3000000*1024 || *u.CachedBytes != 2400000*1024 || *u.FreeBytes != 1000000*1024 {
		t.Fatalf("%+v", u)
	}
	if *u.SwapTotalBytes != 2000000*1024 || *u.SwapUsedBytes != 500000*1024 {
		t.Fatal("swap")
	}
	if MemoryFromMeminfo(map[string]int64{"MemTotal": 10, "MemAvailable": 20}) != nil {
		t.Fatal("available above total is nonsense")
	}
	noSwap := MemoryFromMeminfo(map[string]int64{"MemTotal": 10, "MemAvailable": 5, "SwapTotal": 0})
	if noSwap.SwapTotalBytes != nil {
		t.Fatal("no swap: omitted")
	}
}

func TestSortDisks(t *testing.T) {
	d := SortDisks([]protocol.DiskUsage{{Mount: "/srv"}, {Mount: "/"}, {Mount: "/data"}})
	if d[0].Mount != "/" || d[1].Mount != "/data" || d[2].Mount != "/srv" {
		t.Fatalf("%+v", d)
	}
	many := make([]protocol.DiskUsage, 40)
	if len(SortDisks(many)) != protocol.MaxDisks {
		t.Fatal("cap")
	}
}

// ReadMetrics on the machine running the tests: plausible, read-only.
func TestReadMetricsHere(t *testing.T) {
	m := ReadMetrics()
	if !m.CPUOK {
		t.Fatal("no CPU times")
	}
	if m.Memory == nil || m.Memory.TotalBytes == 0 || m.Memory.UsedBytes > m.Memory.TotalBytes {
		t.Fatalf("memory %+v", m.Memory)
	}
	if len(m.Disks) == 0 || m.Disks[0].Mount != "/" || m.Disks[0].TotalBytes <= 0 {
		t.Fatalf("disks %+v", m.Disks)
	}
}
