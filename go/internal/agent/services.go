package agent

import (
	"context"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// serviceWatch keeps the services the hub asked to watch (TypeWatch) and what
// the agent saw of them, to notice restarts (main PID changed) and stalls
// (no CPU time used for the rule's stall time).
type serviceWatch struct {
	mu    sync.Mutex
	list  []protocol.WatchService
	track map[string]*svcTrack
	files []protocol.WatchFile
	ports []protocol.WatchPort
}

type svcTrack struct {
	pid         int // last non-zero main PID
	cpu         time.Duration
	cpuChanged  time.Time
	restartedAt *time.Time
}

const maxWatched = 200

func (w *serviceWatch) set(list []protocol.WatchService) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var keep []protocol.WatchService
	names := map[string]bool{}
	for _, s := range list {
		if protocol.ValidServiceName(s.Name) != nil || names[s.Name] || len(keep) >= maxWatched {
			continue
		}
		names[s.Name] = true
		keep = append(keep, s)
	}
	w.list = keep
	for n := range w.track {
		if !names[n] {
			delete(w.track, n)
		}
	}
}

// sample asks the platform for the watched services and returns their states
// for a heartbeat (nil when nothing is watched or the platform can't).
func (w *serviceWatch) sample(ctx context.Context, p platform.Platform, now time.Time) []protocol.ServiceState {
	sw, ok := p.(platform.ServiceWatcher)
	w.mu.Lock()
	list := append([]protocol.WatchService(nil), w.list...)
	w.mu.Unlock()
	if !ok || len(list) == 0 {
		return nil
	}
	names := make([]string, len(list))
	for i, s := range list {
		names[i] = s.Name
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := sw.ServiceStates(ctx, names)
	if err != nil {
		return nil // unknown this time: the hub keeps the last state
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.track == nil {
		w.track = map[string]*svcTrack{}
	}
	out := make([]protocol.ServiceState, 0, len(list))
	for _, s := range list {
		st := raw[s.Name]
		t := w.track[s.Name]
		if t == nil {
			t = &svcTrack{pid: st.PID, cpuChanged: now}
			w.track[s.Name] = t
		}
		if st.PID != 0 && t.pid != 0 && st.PID != t.pid {
			at := now
			t.restartedAt = &at
			t.cpu, t.cpuChanged = 0, now
		}
		if st.PID != 0 {
			t.pid = st.PID
		}
		ss := protocol.ServiceState{Name: s.Name, State: st.State, PID: st.PID, RestartedAt: t.restartedAt}
		if s.StallSec > 0 && st.State == protocol.ServiceRunning && st.PID != 0 {
			if cpu, ok := sw.ProcessCPU(ctx, st.PID); ok {
				if cpu != t.cpu {
					t.cpu, t.cpuChanged = cpu, now
				}
				ss.IdleSec = int64(now.Sub(t.cpuChanged) / time.Second)
				if ss.IdleSec >= int64(s.StallSec) {
					ss.State = protocol.ServiceNotResponding
				}
			}
		} else {
			t.cpuChanged = now // the clock starts when it runs again
		}
		out = append(out, ss)
	}
	return out
}
