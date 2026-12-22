package agent

import (
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Live mode: while an app shows this machine, the hub sends liveHeartbeat
// (renewed every 10 s) and heartbeats come every 2–5 s instead of the
// configured interval. They are ordinary heartbeats (buffered, acked); the
// mode ends on its own when the hub stops renewing it, so a lost
// connection can't leave the agent sending fast heartbeats for long.

const maxLive = 300 * time.Second

type liveMode struct {
	mu    sync.Mutex
	until time.Time
	every time.Duration
	kick  chan struct{}
}

// apply takes a liveHeartbeat: seconds > 0 starts or extends live mode (at
// most 5 minutes from now) with the interval clamped to 2–5 s; 0 stops it.
func (l *liveMode) apply(m protocol.LiveHeartbeat, now time.Time) {
	l.mu.Lock()
	if m.Seconds <= 0 {
		l.until, l.every = time.Time{}, 0
	} else {
		sec := min(max(m.IntervalSec, protocol.MinLiveIntervalSec), protocol.MaxLiveIntervalSec)
		l.until = now.Add(min(time.Duration(m.Seconds)*time.Second, maxLive))
		l.every = time.Duration(sec) * time.Second
	}
	l.mu.Unlock()
	if l.kick != nil {
		select {
		case l.kick <- struct{}{}:
		default:
		}
	}
}

// interval: the live interval while live mode lasts (never longer than
// base), else base.
func (l *liveMode) interval(now time.Time, base time.Duration) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.every <= 0 || !now.Before(l.until) || l.every >= base {
		return base
	}
	return l.every
}
