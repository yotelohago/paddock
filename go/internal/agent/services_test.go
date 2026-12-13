package agent

import (
	"context"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type svcPlatform struct {
	platform.Platform
	states map[string]platform.ServiceStatus
	cpu    map[int]time.Duration
}

func (p *svcPlatform) ServiceStates(_ context.Context, names []string) (map[string]platform.ServiceStatus, error) {
	out := map[string]platform.ServiceStatus{}
	for _, n := range names {
		if s, ok := p.states[n]; ok {
			out[n] = s
		} else {
			out[n] = platform.ServiceStatus{State: protocol.ServiceRemoved}
		}
	}
	return out, nil
}

func (p *svcPlatform) ProcessCPU(_ context.Context, pid int) (time.Duration, bool) {
	d, ok := p.cpu[pid]
	return d, ok
}

func TestServiceWatch(t *testing.T) {
	ctx := context.Background()
	p := &svcPlatform{states: map[string]platform.ServiceStatus{"web": {State: "running", PID: 10}}, cpu: map[int]time.Duration{10: time.Second}}
	var w serviceWatch
	if got := w.sample(ctx, p, time.Now()); got != nil {
		t.Fatalf("nothing watched: %+v", got)
	}
	w.set([]protocol.WatchService{{Name: "web", StallSec: 60}, {Name: "gone"}, {Name: "bad;name"}})
	t0 := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	got := w.sample(ctx, p, t0)
	if len(got) != 2 || got[0].State != "running" || got[0].PID != 10 || got[0].RestartedAt != nil || got[1].State != "removed" {
		t.Fatalf("first sample: %+v", got)
	}
	// No CPU used for the stall time: not responding.
	got = w.sample(ctx, p, t0.Add(61*time.Second))
	if got[0].State != protocol.ServiceNotResponding || got[0].IdleSec != 61 {
		t.Fatalf("stalled: %+v", got[0])
	}
	// CPU moves again: running.
	p.cpu[10] = 2 * time.Second
	if got = w.sample(ctx, p, t0.Add(62*time.Second)); got[0].State != "running" || got[0].IdleSec != 0 {
		t.Fatalf("busy again: %+v", got[0])
	}
	// New PID: a restart.
	p.states["web"] = platform.ServiceStatus{State: "running", PID: 11}
	p.cpu[11] = 0
	got = w.sample(ctx, p, t0.Add(90*time.Second))
	if got[0].RestartedAt == nil || !got[0].RestartedAt.Equal(t0.Add(90*time.Second)) || got[0].State != "running" {
		t.Fatalf("restart: %+v", got[0])
	}
	// Unwatching drops the tracking.
	w.set(nil)
	if got := w.sample(ctx, p, t0.Add(100*time.Second)); got != nil || len(w.track) != 0 {
		t.Fatalf("unwatched: %+v %v", got, w.track)
	}
}
