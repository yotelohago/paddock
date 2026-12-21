package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestHeartbeatCPUIsAShareSinceThePreviousOne(t *testing.T) {
	buf, err := OpenBuffer(t.TempDir(), time.Hour, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Close()
	n := uint64(0)
	read := func() platform.Metrics {
		n++
		return platform.Metrics{CPU: platform.CPUTimes{User: 100 * n, System: 50 * n, Idle: 850 * n}, CPUOK: true,
			Memory: &protocol.MemoryUsage{TotalBytes: 8 << 30, UsedBytes: 2 << 30},
			Disks:  []protocol.DiskUsage{{Mount: "/", TotalBytes: 100, FreeBytes: 40}}}
	}
	a := &Agent{Platform: stubPlatform{}, Buffer: buf, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Config: Config{},
		newRecord: make(chan struct{}, 1), traffic: trafficWatch{kick: make(chan struct{}, 1)}, readMetrics: read}
	a.recordHeartbeat(context.Background())
	a.recordHeartbeat(context.Background())
	recs := buf.After(0, 10)
	if len(recs) != 2 {
		t.Fatalf("records %d", len(recs))
	}
	var first, second protocol.Heartbeat
	if json.Unmarshal(recs[0].Payload, &first) != nil || json.Unmarshal(recs[1].Payload, &second) != nil {
		t.Fatal("decode")
	}
	if first.CPU != nil {
		t.Fatal("the first heartbeat has nothing to compare with")
	}
	if first.Memory == nil || len(first.Disks) != 1 {
		t.Fatal("memory and disks are in every heartbeat")
	}
	if second.CPU == nil || second.CPU.UsedPercent != 15 || *second.CPU.User != 10 || *second.CPU.System != 5 {
		t.Fatalf("cpu %+v", second.CPU)
	}
}
