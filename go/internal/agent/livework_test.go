//go:build !readonly

package agent

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A hub sending watches in a loop gets one heartbeat at a time, at most one
// a second, and no goroutine per watch.
func TestWatchCoalescesHeartbeats(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	before := runtime.NumGoroutine()
	for i := 0; i < 2000; i++ {
		a.applyWatch(protocol.Watch{Files: []protocol.WatchFile{{Path: "/var/log/x"}}})
	}
	if n := runtime.NumGoroutine(); n > before+5 {
		t.Fatalf("goroutines %d -> %d", before, n)
	}
	if len(a.hbNow) != 1 {
		t.Fatalf("pending heartbeat requests: %d", len(a.hbNow))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.sampleLoop(ctx) }()
	stop := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(stop) {
		a.applyWatch(protocol.Watch{})
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if n := a.Buffer.LastSeq(); n > 3 {
		t.Fatalf("%d heartbeats in 1.5 s of watches", n)
	}
}

// Unsigned process-list and container requests run a few at a time; the
// rest are dropped, never queued as goroutines.
func TestLiveRequestsBounded(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	release := make(chan struct{})
	var inFlight, most atomic.Int32
	a.readProcs = func() ([]platform.Proc, error) {
		n := inFlight.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
		return nil, nil
	}
	started := 0
	for i := 0; i < 100; i++ {
		if a.liveWork.processes.try(func() { a.answerProcessList(protocol.ProcessListRequest{RequestID: "r"}) }) {
			started++
		}
	}
	time.Sleep(50 * time.Millisecond)
	if started != maxLiveAnswers || most.Load() > maxLiveAnswers {
		t.Fatalf("started %d, at once %d", started, most.Load())
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for !a.liveWork.processes.try(func() {}) {
		if time.Now().After(deadline) {
			t.Fatal("workers never freed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
