package agent

import (
	"runtime"
	"sort"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Process list (SPEC §29 step 2): answered live, never buffered.

// procReading is the previous list, so CPU is a share of the time since.
type procReading struct {
	at  time.Time
	cpu map[string]time.Duration
}

// procFresh: a previous reading older than this is too stale to compare
// with; the agent takes two readings half a second apart instead.
const procFresh = 15 * time.Second

func (a *Agent) answerProcessList(req protocol.ProcessListRequest) {
	if a.readProcs == nil || req.RequestID == "" || len(req.RequestID) > 64 {
		return
	}
	list, ok := a.processList(time.Now)
	if !ok {
		return
	}
	list.RequestID = req.RequestID
	a.sendLive(protocol.TypeProcessList, list)
}

func (a *Agent) processList(now func() time.Time) (protocol.ProcessList, bool) {
	a.procMu.Lock()
	defer a.procMu.Unlock()
	cur, err := a.readProcs()
	if err != nil {
		a.Log.Warn("process list", "err", err)
		return protocol.ProcessList{}, false
	}
	at := now()
	if a.procPrev == nil || at.Sub(a.procPrev.at) > procFresh {
		a.procPrev = &procReading{at: at, cpu: cpuTimes(cur)}
		time.Sleep(500 * time.Millisecond)
		if cur, err = a.readProcs(); err != nil {
			return protocol.ProcessList{}, false
		}
		at = now()
	}
	var memPct *float64
	if a.readMetrics != nil {
		if m := a.readMetrics().Memory; m != nil && m.TotalBytes > 0 {
			v := float64(m.UsedBytes) * 100 / float64(m.TotalBytes)
			memPct = &v
		}
	}
	list := buildProcessList(cur, *a.procPrev, at, runtime.NumCPU(), memPct, platform.ProcStateFromCPU)
	a.procPrev = &procReading{at: at, cpu: cpuTimes(cur)}
	return list, true
}

func cpuTimes(ps []platform.Proc) map[string]time.Duration {
	m := make(map[string]time.Duration, len(ps))
	for _, p := range ps {
		m[p.Key()] = p.CPUTime
	}
	return m
}

// buildProcessList turns a reading into the wire list: CPU since prev (of
// one core), totals, busiest first, capped.
func buildProcessList(cur []platform.Proc, prev procReading, at time.Time, cores int, memPct *float64, stateFromCPU bool) protocol.ProcessList {
	elapsed := at.Sub(prev.at)
	list := protocol.ProcessList{SampledAt: at.UTC(), Processes: make([]protocol.ProcessInfo, 0, len(cur))}
	users := map[string]bool{}
	var busy float64
	for _, p := range cur {
		var cpu float64
		if before, ok := prev.cpu[p.Key()]; ok && elapsed > 0 && p.CPUTime >= before {
			cpu = float64(p.CPUTime-before) * 100 / float64(elapsed)
		}
		state := p.State
		if stateFromCPU && state == protocol.ProcSleeping && cpu >= 0.5 {
			state = protocol.ProcRunning
		}
		info := protocol.ProcessInfo{PID: p.PID, PPID: p.PPID, Name: p.Name, Command: redactCommand(p.Command), User: p.User, State: state,
			CPUPercent: round1(cpu), MemBytes: p.MemBytes, Threads: p.Threads}
		if !p.StartedAt.IsZero() {
			t := p.StartedAt.UTC()
			info.StartedAt = &t
		}
		list.Processes = append(list.Processes, info)
		busy += cpu
		if p.User != "" {
			users[p.User] = true
		}
		switch state {
		case protocol.ProcRunning:
			list.Totals.Running++
		case protocol.ProcSleeping, protocol.ProcIdle:
			list.Totals.Sleeping++
		case protocol.ProcStopped:
			list.Totals.Stopped++
		case protocol.ProcZombie:
			list.Totals.Zombie++
		}
	}
	list.Totals.Count = len(cur)
	list.Totals.Users = len(users)
	list.Totals.Cores = max(cores, 1)
	list.Totals.CPUPercent = round1(min(100, busy/float64(list.Totals.Cores)))
	list.Totals.MemPercent = memPct
	sort.SliceStable(list.Processes, func(i, j int) bool {
		a, b := list.Processes[i], list.Processes[j]
		if a.CPUPercent != b.CPUPercent {
			return a.CPUPercent > b.CPUPercent
		}
		if a.MemBytes != b.MemBytes {
			return a.MemBytes > b.MemBytes
		}
		return a.PID < b.PID
	})
	if len(list.Processes) > protocol.MaxProcesses {
		list.Processes, list.Truncated = list.Processes[:protocol.MaxProcesses], true
	}
	return list
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }
