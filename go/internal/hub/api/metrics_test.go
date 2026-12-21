package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/metrics"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/traffic"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestMetricsHistoryEndpoint(t *testing.T) {
	h := newHarness(t)
	rec := &metrics.Recorder{Store: h.st}
	h.api.MetricsHistory = rec
	h.api.Agents.OnMetrics = rec.Heartbeat
	enr := enrollMachine(t, h, "HW-M1")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.3.0", Hostname: "db-01", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	// The hub moves agent timestamps onto its own (fake) clock, whose offset
	// from real time isn't a whole number of minutes: aim both samples at
	// :20 and :35 of one minute on the hub's clock, so they share it.
	offset := h.clock.Now().Sub(time.Now())
	t0 := h.clock.Now().Add(-10 * time.Minute).Truncate(time.Minute).Add(20 * time.Second).Add(-offset)
	for i, cpu := range []float64{20, 40} { // the same minute: averaged
		user := cpu / 2
		send(t, agent, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: int64(i + 1), SampledAt: t0.Add(time.Duration(i) * 15 * time.Second),
			MemoryPressure: "normal", CPU: &protocol.CPUUsage{UsedPercent: cpu, User: &user},
			Memory: &protocol.MemoryUsage{TotalBytes: 100, UsedBytes: 50},
			Disks:  []protocol.DiskUsage{{Mount: "/", TotalBytes: 200, FreeBytes: 150}}})
	}
	var hist protocol.MetricsHistory
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.do("GET", "/api/v1/machines/"+enr.AgentID+"/metrics?hours=1", adminToken, nil, &hist)
		if len(hist.Points) > 0 && hist.Points[0].CPU != nil && *hist.Points[0].CPU == 30 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(hist.Points) != 1 || hist.StepSec != 60 {
		b, _ := json.Marshal(hist)
		t.Fatalf("history %s", b)
	}
	p := hist.Points[0]
	if *p.CPU != 30 || *p.User != 15 || *p.Memory != 50 || *p.Disk != 25 || p.IOWait != nil || p.Cache != nil {
		b, _ := json.Marshal(p)
		t.Fatalf("point %s", b)
	}
	if code := h.do("GET", "/api/v1/machines/"+enr.AgentID+"/metrics?hours=8761", adminToken, nil, nil); code != 400 {
		t.Fatalf("hours=8761: %d", code)
	}
	if code := h.do("GET", "/api/v1/machines/nope/metrics", adminToken, nil, nil); code != 404 {
		t.Fatalf("unknown machine: %d", code)
	}
}

func TestLongRangesUseHourlyRollup(t *testing.T) {
	h := newHarness(t)
	rec := &metrics.Recorder{Store: h.st, Now: h.clock.Now}
	h.api.MetricsHistory = rec
	agg := &traffic.Aggregator{Store: h.st, Now: h.clock.Now}
	h.api.TrafficHistory = agg
	enr := enrollMachine(t, h, "HW-L1")
	ctx := context.Background()
	now := h.clock.Now()
	// Two days, 100 days ago (beyond the minutes' 30 days, inside the year).
	day := now.Add(-100 * 24 * time.Hour).Truncate(24 * time.Hour)
	for i := 0; i < 48; i++ {
		at := day.Add(time.Duration(i) * time.Hour)
		h.st.AddMetricMinute(ctx, store.MetricMinute{MachineID: enr.AgentID, Minute: at, CPUN: 1, CPU: 40, MemN: 1, Mem: 60})
		h.st.AddTrafficMinutes(ctx, []store.TrafficMinute{{MachineID: enr.AgentID, Minute: at, RxBytes: 3600, TxBytes: 360, Secs: 60}})
	}
	if err := h.st.RollupHours(ctx, day); err != nil {
		t.Fatal(err)
	}
	var mh protocol.MetricsHistory
	if code := h.do("GET", "/api/v1/machines/"+enr.AgentID+"/metrics?hours=8760", adminToken, nil, &mh); code != 200 {
		t.Fatalf("metrics: %d", code)
	}
	if mh.StepSec != 86400 || len(mh.Points) != 2 || *mh.Points[0].CPU != 40 {
		b, _ := json.Marshal(mh)
		t.Fatalf("%s", b)
	}
	var th protocol.TrafficHistory
	if code := h.do("GET", "/api/v1/machines/"+enr.AgentID+"/traffic?hours=8760", adminToken, nil, &th); code != 200 {
		t.Fatalf("traffic: %d", code)
	}
	if len(th.Points) != 2 || th.Points[0].RxBytesPerSec != 60 {
		b, _ := json.Marshal(th)
		t.Fatalf("%s", b)
	}
}
