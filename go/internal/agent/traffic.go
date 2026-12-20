package agent

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Live traffic (SPEC §22). Heartbeats carry cumulative interface counters;
// while the hub keeps a trafficWatch alive (renewed every 10 s) the agent
// sends one trafficSample per second. Samples are fire-and-forget: never
// buffered, never written to disk, dropped when there's no connection.

// trafficSource reads the counters (the platform, or a fake in tests).
type trafficSource interface {
	Counters() ([]protocol.InterfaceCounters, error)
	Snapshot(ctx context.Context, ports []int) platform.TrafficStats
}

type platformTraffic struct{}

func (platformTraffic) Counters() ([]protocol.InterfaceCounters, error) {
	return platform.NetCounters()
}
func (platformTraffic) Snapshot(ctx context.Context, ports []int) platform.TrafficStats {
	return platform.TrafficSnapshot(ctx, ports)
}

const maxTrafficWatch = 300 * time.Second

// trafficWatch is what the hub asked for: until when, and which ports.
type trafficWatch struct {
	mu    sync.Mutex
	until time.Time
	ports []int
	kick  chan struct{}
}

// apply takes a trafficWatch message: seconds > 0 starts or extends the
// watch (at most 5 minutes from now), 0 stops it; ports replace the list.
func (w *trafficWatch) apply(m protocol.TrafficWatch, now time.Time) {
	w.mu.Lock()
	if m.Seconds <= 0 {
		w.until, w.ports = time.Time{}, nil
	} else {
		d := min(time.Duration(m.Seconds)*time.Second, maxTrafficWatch)
		w.until = now.Add(d)
		ports := []int{}
		for _, p := range m.Ports {
			if p >= 1 && p <= 65535 && !slices.Contains(ports, p) && len(ports) < protocol.MaxTrafficPorts {
				ports = append(ports, p)
			}
		}
		w.ports = ports
	}
	w.mu.Unlock()
	if w.kick != nil {
		select {
		case w.kick <- struct{}{}:
		default:
		}
	}
}

// state: whether the watch is on at now, and its ports.
func (w *trafficWatch) state(now time.Time) (bool, []int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !now.Before(w.until) {
		return false, nil
	}
	return true, slices.Clone(w.ports)
}

type trafficReading struct {
	at    time.Time
	ports []int
	st    platform.TrafficStats
}

// trafficSample turns two readings into rates over the time between them.
// Counters that went backwards (a reboot, an interface reset, a 32-bit wrap)
// give no rate for that interval rather than a wrong one.
func trafficSample(prev, cur trafficReading) protocol.TrafficSample {
	s := protocol.TrafficSample{SampledAt: cur.at.UTC()}
	dt := cur.at.Sub(prev.at).Seconds()
	if dt <= 0 {
		return s
	}
	rate := func(a, b uint64) (float64, bool) {
		if b < a {
			return 0, false
		}
		return float64(b-a) / dt, true
	}
	old := map[string]protocol.InterfaceCounters{}
	for _, i := range prev.st.Interfaces {
		old[i.Name] = i
	}
	for _, i := range cur.st.Interfaces {
		p, ok := old[i.Name]
		if !ok {
			continue
		}
		rx, ok1 := rate(p.RxBytes, i.RxBytes)
		tx, ok2 := rate(p.TxBytes, i.TxBytes)
		rp, ok3 := rate(p.RxPackets, i.RxPackets)
		tp, ok4 := rate(p.TxPackets, i.TxPackets)
		if !ok1 || !ok2 || !ok3 || !ok4 {
			continue
		}
		s.RxBytesPerSec += rx
		s.TxBytesPerSec += tx
		s.RxPacketsPerSec += rp
		s.TxPacketsPerSec += tp
		s.Interfaces = append(s.Interfaces, protocol.InterfaceRate{Name: i.Name, RxBytesPerSec: rx, TxBytesPerSec: tx})
	}
	if prev.st.PassiveOpens != nil && cur.st.PassiveOpens != nil {
		if v, ok := rate(*prev.st.PassiveOpens, *cur.st.PassiveOpens); ok {
			s.AcceptsPerSec = &v
		}
	}
	if prev.st.ListenDrops != nil && cur.st.ListenDrops != nil {
		if v, ok := rate(*prev.st.ListenDrops, *cur.st.ListenDrops); ok {
			s.ListenDropsPerSec = &v
		}
	}
	if prev.st.CPUOK && cur.st.CPUOK && cur.st.CPUTotal > prev.st.CPUTotal && cur.st.CPUBusy >= prev.st.CPUBusy {
		v := float64(cur.st.CPUBusy-prev.st.CPUBusy) * 100 / float64(cur.st.CPUTotal-prev.st.CPUTotal)
		v = min(max(v, 0), 100)
		s.CPUPercent = &v
	}
	s.MemUsedPercent, s.Load1 = cur.st.MemUsedPercent, cur.st.Load1
	s.ConntrackCount, s.ConntrackMax = cur.st.ConntrackCount, cur.st.ConntrackMax
	if cur.st.Conns != nil {
		for _, p := range cur.ports {
			now, measured := cur.st.Conns[p]
			if !measured {
				continue
			}
			pt := protocol.PortTraffic{Port: p, Established: len(now)}
			// New connections only when the previous reading looked at the same port.
			if before, ok := prev.st.Conns[p]; ok && slices.Contains(prev.ports, p) {
				n := 0
				for k := range now {
					if _, seen := before[k]; !seen {
						n++
					}
				}
				v := float64(n) / dt
				pt.NewPerSec = &v
			}
			s.Ports = append(s.Ports, pt)
		}
	}
	return s
}

// trafficLoop streams samples while a watch is on; idle otherwise.
func (a *Agent) trafficLoop(ctx context.Context) {
	if a.trafficSrc == nil {
		<-ctx.Done()
		return
	}
	for {
		if on, _ := a.traffic.state(time.Now()); !on {
			select {
			case <-ctx.Done():
				return
			case <-a.traffic.kick:
				continue
			}
		}
		a.streamTraffic(ctx)
	}
}

func (a *Agent) streamTraffic(ctx context.Context) {
	_, ports := a.traffic.state(time.Now())
	prev := trafficReading{at: time.Now(), ports: ports, st: a.trafficSrc.Snapshot(ctx, ports)}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		on, ports := a.traffic.state(time.Now())
		if !on {
			return
		}
		cur := trafficReading{at: time.Now(), ports: ports, st: a.trafficSrc.Snapshot(ctx, ports)}
		a.sendLive(protocol.TypeTrafficSample, trafficSample(prev, cur))
		prev = cur
	}
}

// sendLive sends on the current connection or drops the message: live data
// is worthless later, so it never goes to the outbox or the buffer.
func (a *Agent) sendLive(typ string, payload any) {
	a.mu.Lock()
	s := a.session
	a.mu.Unlock()
	if s == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.send(ctx, typ, payload)
}

// netCounters for the heartbeat; nil when the platform can't read them.
func (a *Agent) netCounters() *protocol.NetCounters {
	if a.trafficSrc == nil {
		return nil
	}
	list, err := a.trafficSrc.Counters()
	if err != nil || len(list) == 0 {
		return nil
	}
	return &protocol.NetCounters{Interfaces: list}
}
