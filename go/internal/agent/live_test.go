package agent

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestLiveModeInterval(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)
	base := 15 * time.Second
	var l liveMode
	if got := l.interval(t0, base); got != base {
		t.Fatalf("off: %v", got)
	}
	l.apply(protocol.LiveHeartbeat{Seconds: 30, IntervalSec: 2}, t0)
	if got := l.interval(t0.Add(29*time.Second), base); got != 2*time.Second {
		t.Fatalf("live: %v", got)
	}
	// It lapses on its own when the hub stops renewing it.
	if got := l.interval(t0.Add(30*time.Second), base); got != base {
		t.Fatalf("lapsed: %v", got)
	}
	// Renewed: extended from the renewal; out-of-range intervals are clamped.
	l.apply(protocol.LiveHeartbeat{Seconds: 30, IntervalSec: 1}, t0.Add(20*time.Second))
	if got := l.interval(t0.Add(45*time.Second), base); got != 2*time.Second {
		t.Fatalf("clamped low: %v", got)
	}
	l.apply(protocol.LiveHeartbeat{Seconds: 30, IntervalSec: 60}, t0)
	if got := l.interval(t0, base); got != 5*time.Second {
		t.Fatalf("clamped high: %v", got)
	}
	// Never slower than the configured interval.
	if got := l.interval(t0, 3*time.Second); got != 3*time.Second {
		t.Fatalf("base faster: %v", got)
	}
	// At most 5 minutes per message.
	l.apply(protocol.LiveHeartbeat{Seconds: 100000, IntervalSec: 2}, t0)
	if got := l.interval(t0.Add(301*time.Second), base); got != base {
		t.Fatalf("capped: %v", got)
	}
	// 0 stops.
	l.apply(protocol.LiveHeartbeat{Seconds: 30, IntervalSec: 2}, t0)
	l.apply(protocol.LiveHeartbeat{Seconds: 0}, t0.Add(time.Second))
	if got := l.interval(t0.Add(2*time.Second), base); got != base {
		t.Fatalf("stopped: %v", got)
	}
}

func TestLiveModeKicks(t *testing.T) {
	l := liveMode{kick: make(chan struct{}, 1)}
	l.apply(protocol.LiveHeartbeat{Seconds: 30, IntervalSec: 2}, time.Now())
	l.apply(protocol.LiveHeartbeat{Seconds: 30, IntervalSec: 2}, time.Now()) // never blocks
	select {
	case <-l.kick:
	default:
		t.Fatal("no kick")
	}
}
