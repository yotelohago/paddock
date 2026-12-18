package traffic

import (
	"context"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type sent struct {
	machine string
	w       protocol.TrafficWatch
}

func manager(now *time.Time) (*Manager, *[]sent) {
	var mu sync.Mutex
	out := &[]sent{}
	m := &Manager{
		Send: func(id, typ string, p any) bool {
			mu.Lock()
			defer mu.Unlock()
			*out = append(*out, sent{id, p.(protocol.TrafficWatch)})
			return true
		},
		Connected: func(id string) bool { return id != "m-off" },
		Bus:       events.NewBus(),
		Now:       func() time.Time { return *now },
	}
	return m, out
}

func none(string) string { return "" }

func TestWatchLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)
	m, out := manager(&now)
	r := m.Watch("admin-a", protocol.TrafficWatchRequest{MachineIDs: []string{"m1", "m-off"}, Ports: []int{443}}, none)
	if len(r.Watching) != 1 || r.Unavailable["m-off"] != "offline" || r.Seconds != 30 {
		t.Fatalf("response %+v", r)
	}
	// Both are told (the offline one starts if it connects during the watch); unknown ones never.
	if len(*out) != 2 || (*out)[0].w.Seconds != 30 || (*out)[0].w.Ports[0] != 443 {
		t.Fatalf("sent %+v", *out)
	}
	unk := m.Watch("admin-c", protocol.TrafficWatchRequest{MachineIDs: []string{"aws:i-0abc"}}, func(string) string { return "no Paddock agent" })
	if unk.Unavailable["aws:i-0abc"] != "no Paddock agent" {
		t.Fatalf("%+v", unk)
	}
	for _, x := range *out {
		if x.machine == "aws:i-0abc" {
			t.Fatal("told a machine without an agent")
		}
	}
	// A second admin watches the same machine on another port: the agent gets both.
	m.Watch("admin-b", protocol.TrafficWatchRequest{MachineIDs: []string{"m1"}, Ports: []int{80}}, none)
	lastFor := func(id string) sent {
		for i := len(*out) - 1; i >= 0; i-- {
			if (*out)[i].machine == id {
				return (*out)[i]
			}
		}
		return sent{}
	}
	last := lastFor("m1")
	if len(last.w.Ports) != 2 || last.w.Ports[0] != 80 || last.w.Ports[1] != 443 {
		t.Fatalf("union %+v", last)
	}
	// Admin A stops; B still watches: no stop.
	m.Watch("admin-a", protocol.TrafficWatchRequest{}, none)
	if last := lastFor("m1"); last.w.Seconds == 0 {
		t.Fatal("stopped while another admin watches")
	}
	if last := lastFor("m-off"); last.w.Seconds != 0 {
		t.Fatal("m-off (only admin A watched it) wasn't told to stop")
	}
	// B's lease runs out without renewal: the agent is told to stop, once.
	now = now.Add(31 * time.Second)
	n := len(*out)
	m.sync()
	stops := map[string]bool{}
	for _, x := range (*out)[n:] {
		if x.w.Seconds != 0 {
			t.Fatalf("renewed after expiry: %+v", x)
		}
		stops[x.machine] = true
	}
	if !stops["m1"] || len(stops) != 1 {
		t.Fatalf("expected one stop, for m1: %+v", (*out)[n:])
	}
	n = len(*out)
	m.sync()
	if len(*out) != n {
		t.Fatal("stopped twice")
	}
}

func TestSamplesOnlyFromWatchedMachines(t *testing.T) {
	now := time.Now()
	m, _ := manager(&now)
	evs, cancel := m.Bus.Subscribe(8)
	defer cancel()
	s := protocol.TrafficSample{SampledAt: now, RxBytesPerSec: 100, TxBytesPerSec: 200}
	if m.Sample("m1", s) {
		t.Fatal("relayed an unwatched machine")
	}
	m.Watch("a", protocol.TrafficWatchRequest{MachineIDs: []string{"m1"}}, none)
	if !m.Sample("m1", s) || len(evs) != 1 {
		t.Fatal("not relayed")
	}
	bad := s
	bad.RxBytesPerSec = math.NaN()
	neg := -1.0
	bad2 := s
	bad2.CPUPercent = &neg
	if m.Sample("m1", bad) || m.Sample("m1", bad2) {
		t.Fatal("impossible numbers relayed")
	}
}

func counters(rx, tx uint64) *protocol.NetCounters {
	return &protocol.NetCounters{Interfaces: []protocol.InterfaceCounters{{Name: "en0", RxBytes: rx, TxBytes: tx}}}
}

func TestAggregator(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 12, 17, 20, 0, 5, 0, time.UTC)
	st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "m1", HardwareUUID: "hw", Hostname: "web", Now: t0,
		AgentToken: store.TokenRecord{ID: "a", Salt: []byte("s"), Hash: []byte("h"), CreatedAt: t0}})
	now := t0
	a := &Aggregator{Store: st, Now: func() time.Time { return now }}
	a.Heartbeat("m1", t0, nil) // older agents: nothing
	a.Heartbeat("m1", t0, counters(0, 0))
	a.Heartbeat("m1", t0.Add(15*time.Second), counters(15_000_000, 1_500_000)) // 1 MB/s in, 100 KB/s out
	a.Heartbeat("m1", t0.Add(30*time.Second), counters(30_000_000, 3_000_000))
	a.Heartbeat("m1", t0.Add(20*time.Second), counters(1, 1))                   // late backfill: ignored
	a.Heartbeat("m1", t0.Add(60*time.Second), counters(100, 100))               // reboot: reset, skipped
	a.Heartbeat("m1", t0.Add(75*time.Second), counters(1_500_100, 150_100))     // 100 KB/s in
	a.Heartbeat("m1", t0.Add(20*time.Minute), counters(99_000_000, 99_000_000)) // after a 19-minute gap: skipped

	// Served from memory before any flush.
	pts, err := a.History(ctx, "m1", t0.Add(-time.Hour), t0.Add(time.Hour))
	if err != nil || len(pts) != 2 || pts[0].RxBytesPerSec != 1_000_000 || pts[0].TxBytesPerSec != 100_000 || pts[1].RxBytesPerSec != 100_000 {
		t.Fatalf("memory: %v %+v", err, pts)
	}
	// Finished minutes go to the database; the result is the same.
	now = t0.Add(30 * time.Minute)
	if err := a.Flush(ctx, false); err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListTrafficMinutes(ctx, "m1", t0.Add(-time.Hour), t0.Add(time.Hour))
	if len(rows) != 2 {
		t.Fatalf("stored %+v", rows)
	}
	again, _ := a.History(ctx, "m1", t0.Add(-time.Hour), t0.Add(time.Hour))
	if len(again) != 2 || again[0] != pts[0] || again[1] != pts[1] {
		t.Fatalf("after flush %+v", again)
	}
	// A minute split between a flush and memory adds up.
	a.Heartbeat("m1", t0.Add(20*time.Minute+15*time.Second), counters(99_150_000, 99_000_000))
	now = t0.Add(20*time.Minute + 59*time.Second)
	a.Flush(ctx, true)
	a.Heartbeat("m1", t0.Add(20*time.Minute+30*time.Second), counters(99_300_000, 99_000_000))
	p, _ := a.History(ctx, "m1", t0.Add(19*time.Minute), t0.Add(time.Hour))
	if len(p) != 1 || p[0].RxBytesPerSec != 10_000 {
		t.Fatalf("split minute %+v", p)
	}
	a.Forget("m1")
	if len(a.last) != 0 || len(a.pending) != 0 {
		t.Fatal("forget")
	}
}
