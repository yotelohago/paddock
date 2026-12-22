package live

import (
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type sent struct {
	machine string
	l       protocol.LiveHeartbeat
}

func manager(clk *clock.Fake) (*Manager, func() []sent) {
	var mu sync.Mutex
	var out []sent
	m := &Manager{
		Send: func(id, typ string, p any) bool {
			if typ != protocol.TypeLiveHeartbeat {
				panic(typ)
			}
			mu.Lock()
			defer mu.Unlock()
			out = append(out, sent{id, p.(protocol.LiveHeartbeat)})
			return true
		},
		Connected: func(id string) bool { return id != "m-off" },
		Now:       clk.Now,
	}
	return m, func() []sent {
		mu.Lock()
		defer mu.Unlock()
		c := out
		out = nil
		return c
	}
}

func none(string) string { return "" }

func lastFor(s []sent, id string) (protocol.LiveHeartbeat, bool) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i].machine == id {
			return s[i].l, true
		}
	}
	return protocol.LiveHeartbeat{}, false
}

func TestLeaseLifecycle(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC))
	m, take := manager(clk)

	r := m.Watch("admin-a", protocol.LiveWatchRequest{MachineIDs: []string{"m1", "m-off", "aws:i-1"}},
		func(id string) string {
			if id == "aws:i-1" {
				return "no Paddock agent"
			}
			return ""
		})
	if len(r.Watching) != 1 || r.Watching[0] != "m1" || r.Unavailable["m-off"] != "offline" || r.Unavailable["aws:i-1"] != "no Paddock agent" ||
		r.Seconds != 30 || r.IntervalSec != 2 {
		t.Fatalf("response %+v", r)
	}
	s := take()
	if l, ok := lastFor(s, "m1"); !ok || l.Seconds != 30 || l.IntervalSec != 2 {
		t.Fatalf("m1 not told: %+v", s)
	}
	if _, ok := lastFor(s, "m-off"); ok {
		t.Fatal("sent to an offline machine")
	}
	if m.Watching("m1") != 2 || m.Watching("m-off") != 2 {
		t.Fatal("the offline machine stays in the lease")
	}

	// A second viewer (another app) asks for 5 s: the shortest wins.
	m.Watch("admin-b", protocol.LiveWatchRequest{MachineIDs: []string{"m1"}, IntervalSec: 5}, none)
	if l, _ := lastFor(take(), "m1"); l.IntervalSec != 2 {
		t.Fatalf("two viewers: %+v", l)
	}

	// Admin A closes the detail; B still watches at 5 s.
	m.Watch("admin-a", protocol.LiveWatchRequest{}, none)
	s = take()
	if l, _ := lastFor(s, "m1"); l.Seconds == 0 || l.IntervalSec != 5 {
		t.Fatalf("one viewer left: %+v", l)
	}
	if l, ok := lastFor(s, "m-off"); !ok || l.Seconds != 0 {
		t.Fatal("m-off (only A watched it) wasn't told to stop")
	}

	// B renews within the lease: still live after the first lease would have ended.
	clk.Advance(20 * time.Second)
	m.Watch("admin-b", protocol.LiveWatchRequest{MachineIDs: []string{"m1"}, IntervalSec: 5}, none)
	clk.Advance(20 * time.Second)
	m.sync()
	if l, _ := lastFor(take(), "m1"); l.Seconds != 30 {
		t.Fatalf("renewed lease lapsed: %+v", l)
	}

	// B's app goes away without saying so: after 30 s the hub stops the agent.
	clk.Advance(10 * time.Second)
	m.sync()
	if l, ok := lastFor(take(), "m1"); !ok || l.Seconds != 0 {
		t.Fatalf("not stopped after the lease lapsed: %+v", l)
	}
	if m.Watching("m1") != 0 {
		t.Fatal("still marked live")
	}
	// Nothing more is sent once stopped.
	clk.Advance(10 * time.Second)
	m.sync()
	if s := take(); len(s) != 0 {
		t.Fatalf("sent after stop: %+v", s)
	}
}

func TestRequestValidation(t *testing.T) {
	for _, iv := range []int{1, 6, -1} {
		if (protocol.LiveWatchRequest{MachineIDs: []string{"m"}, IntervalSec: iv}).Validate() == nil {
			t.Errorf("interval %d accepted", iv)
		}
	}
	ids := make([]string, 51)
	if (protocol.LiveWatchRequest{MachineIDs: ids}).Validate() == nil {
		t.Error("51 machines accepted")
	}
	if r := (protocol.LiveWatchRequest{}); r.Validate() != nil || r.Interval() != 2 {
		t.Error("an empty request stops; the default interval is 2 s")
	}
}
