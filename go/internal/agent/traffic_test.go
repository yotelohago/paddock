package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func u(v uint64) *uint64 { return &v }

func reading(at time.Time, rx, tx uint64, opens, drops *uint64, busy, total uint64, ports []int, conns map[int]map[string]struct{}) trafficReading {
	return trafficReading{at: at, ports: ports, st: platform.TrafficStats{
		Interfaces:   []protocol.InterfaceCounters{{Name: "eth0", RxBytes: rx, TxBytes: tx, RxPackets: rx / 1000, TxPackets: tx / 1000}},
		PassiveOpens: opens, ListenDrops: drops, CPUBusy: busy, CPUTotal: total, CPUOK: total > 0, Conns: conns}}
}

func set(keys ...string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, k := range keys {
		m[k] = struct{}{}
	}
	return m
}

func TestTrafficSampleRates(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)
	prev := reading(t0, 1_000_000, 2_000_000, u(100), u(5), 1000, 10000, []int{443},
		map[int]map[string]struct{}{443: set("a:1", "b:2")})
	cur := reading(t0.Add(2*time.Second), 3_000_000, 2_400_000, u(180), u(5), 1600, 11000, []int{443},
		map[int]map[string]struct{}{443: set("b:2", "c:3", "d:4")})
	s := trafficSample(prev, cur)
	if s.RxBytesPerSec != 1_000_000 || s.TxBytesPerSec != 200_000 || s.RxPacketsPerSec != 1000 || len(s.Interfaces) != 1 {
		t.Fatalf("throughput %+v", s)
	}
	if s.AcceptsPerSec == nil || *s.AcceptsPerSec != 40 || s.ListenDropsPerSec == nil || *s.ListenDropsPerSec != 0 {
		t.Fatalf("accepts/drops %v %v", s.AcceptsPerSec, s.ListenDropsPerSec)
	}
	if s.CPUPercent == nil || *s.CPUPercent != 60 {
		t.Fatalf("cpu %v", s.CPUPercent)
	}
	if len(s.Ports) != 1 || s.Ports[0].Established != 3 || s.Ports[0].NewPerSec == nil || *s.Ports[0].NewPerSec != 1 {
		t.Fatalf("ports %+v", s.Ports)
	}
	if !s.SampledAt.Equal(cur.at) {
		t.Fatal("sampledAt")
	}
	// Connection tracking passes through as read (a level, not a rate).
	cur.st.ConntrackCount, cur.st.ConntrackMax = u(7412), u(7680)
	if s := trafficSample(prev, cur); s.ConntrackCount == nil || *s.ConntrackCount != 7412 || *s.ConntrackMax != 7680 {
		t.Fatalf("conntrack %v %v", s.ConntrackCount, s.ConntrackMax)
	}
}

func TestTrafficSampleSkipsResetsAndUnknowns(t *testing.T) {
	t0 := time.Now()
	prev := reading(t0, 5_000_000, 5_000_000, u(500), nil, 2000, 9000, nil, nil)
	// Counters went backwards (reboot / interface reset / wrap); CPU total too.
	cur := reading(t0.Add(time.Second), 100, 200, u(10), u(3), 100, 500, nil, nil)
	s := trafficSample(prev, cur)
	if s.RxBytesPerSec != 0 || len(s.Interfaces) != 0 || s.AcceptsPerSec != nil || s.ListenDropsPerSec != nil || s.CPUPercent != nil {
		t.Fatalf("reset should give no rate: %+v", s)
	}
	// Zero or negative elapsed time: nothing, not infinity.
	if z := trafficSample(cur, cur); z.RxBytesPerSec != 0 || z.AcceptsPerSec != nil {
		t.Fatalf("dt=0: %+v", z)
	}
	// An interface only in the new reading has no rate yet.
	cur2 := cur
	cur2.at = cur.at.Add(time.Second)
	cur2.st.Interfaces = append(cur2.st.Interfaces, protocol.InterfaceCounters{Name: "wg0", RxBytes: 1 << 30})
	if s := trafficSample(cur, cur2); len(s.Interfaces) != 1 {
		t.Fatalf("new interface: %+v", s.Interfaces)
	}
	// A port first watched in this reading: count, but no "new" rate.
	p1 := reading(t0, 0, 0, nil, nil, 0, 0, nil, nil)
	p2 := reading(t0.Add(time.Second), 0, 0, nil, nil, 0, 0, []int{80}, map[int]map[string]struct{}{80: set("x:1")})
	if s := trafficSample(p1, p2); len(s.Ports) != 1 || s.Ports[0].Established != 1 || s.Ports[0].NewPerSec != nil {
		t.Fatalf("first port reading: %+v", s.Ports)
	}
}

func TestTrafficWatchLifecycle(t *testing.T) {
	w := trafficWatch{kick: make(chan struct{}, 1)}
	now := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)
	if on, _ := w.state(now); on {
		t.Fatal("on before any watch")
	}
	w.apply(protocol.TrafficWatch{Seconds: 30, Ports: []int{443, 443, 0, 70000, 80}}, now)
	if on, ports := w.state(now.Add(29 * time.Second)); !on || len(ports) != 2 || ports[0] != 443 || ports[1] != 80 {
		t.Fatalf("started: %v %v", on, ports)
	}
	if len(w.kick) != 1 {
		t.Fatal("not kicked")
	}
	if on, _ := w.state(now.Add(30 * time.Second)); on {
		t.Fatal("still on after it lapsed")
	}
	// Renewed: extends from the renewal.
	w.apply(protocol.TrafficWatch{Seconds: 30, Ports: []int{443}}, now.Add(20*time.Second))
	if on, _ := w.state(now.Add(45 * time.Second)); !on {
		t.Fatal("renewal didn't extend")
	}
	// At most 5 minutes, whatever the hub asks.
	w.apply(protocol.TrafficWatch{Seconds: 86400}, now)
	if on, _ := w.state(now.Add(301 * time.Second)); on {
		t.Fatal("cap ignored")
	}
	// Port cap.
	many := []int{}
	for p := 1; p <= 20; p++ {
		many = append(many, p)
	}
	w.apply(protocol.TrafficWatch{Seconds: 10, Ports: many}, now)
	if _, ports := w.state(now); len(ports) != protocol.MaxTrafficPorts {
		t.Fatalf("ports %v", ports)
	}
	w.apply(protocol.TrafficWatch{Seconds: 0}, now)
	if on, _ := w.state(now); on {
		t.Fatal("stop ignored")
	}
}

type fakeTraffic struct {
	mu    sync.Mutex
	calls int
	ports [][]int
}

func (f *fakeTraffic) Counters() ([]protocol.InterfaceCounters, error) {
	return []protocol.InterfaceCounters{{Name: "eth0", RxBytes: 10, TxBytes: 20}}, nil
}

func (f *fakeTraffic) Snapshot(_ context.Context, ports []int) platform.TrafficStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.ports = append(f.ports, ports)
	n := uint64(f.calls) * 1000
	return platform.TrafficStats{Interfaces: []protocol.InterfaceCounters{{Name: "eth0", RxBytes: n, TxBytes: n}}}
}

func TestHeartbeatCarriesCountersAndSamplesNeverTouchTheBuffer(t *testing.T) {
	buf, err := OpenBuffer(t.TempDir(), time.Hour, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Close()
	src := &fakeTraffic{}
	a := &Agent{Platform: stubPlatform{}, Buffer: buf, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Config: Config{},
		newRecord: make(chan struct{}, 1), traffic: trafficWatch{kick: make(chan struct{}, 1)}, trafficSrc: src}
	a.recordHeartbeat(context.Background())
	recs := buf.After(0, 10)
	if len(recs) != 1 {
		t.Fatalf("records %d", len(recs))
	}
	var hb protocol.Heartbeat
	if err := json.Unmarshal(recs[0].Payload, &hb); err != nil {
		t.Fatal(err)
	}
	if hb.Net == nil || len(hb.Net.Interfaces) != 1 || hb.Net.Interfaces[0].Name != "eth0" {
		t.Fatalf("heartbeat net %+v", hb.Net)
	}
	last := buf.LastSeq()

	// Stream for a little over two seconds with no connection: samples are
	// taken and dropped, nothing is buffered.
	a.traffic.apply(protocol.TrafficWatch{Seconds: 2, Ports: []int{443}}, time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { a.trafficLoop(ctx); close(done) }()
	time.Sleep(2500 * time.Millisecond)
	src.mu.Lock()
	calls := src.calls
	gotPorts := src.ports[0]
	src.mu.Unlock()
	if calls < 2 || len(gotPorts) != 1 || gotPorts[0] != 443 {
		t.Fatalf("snapshots %d ports %v", calls, gotPorts)
	}
	if buf.LastSeq() != last {
		t.Fatal("a live sample went into the buffer")
	}
	// The watch lapsed after 2 s: the loop is idle again, not sampling.
	src.mu.Lock()
	idle := src.calls
	src.mu.Unlock()
	time.Sleep(1200 * time.Millisecond)
	src.mu.Lock()
	after := src.calls
	src.mu.Unlock()
	if after != idle {
		t.Fatalf("still sampling after the watch lapsed: %d → %d", idle, after)
	}
	cancel()
	<-done
}
