package loadtest

import (
	"math"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Limits a resource counts as saturated at.
const (
	CPULimit       = 90.0
	MemoryLimit    = 95.0
	ConntrackLimit = 0.95 // of the table's size
)

// rate: the connection rate of one point, from the port when the agent
// could read it, else machine-wide accepts.
func rate(p protocol.LoadTestPoint, source string) *float64 {
	if source == protocol.RateFromPort {
		return p.NewPerSec
	}
	if source == protocol.RateFromMachine {
		return p.AcceptsPerSec
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

func maxPtr(cur *float64, v *float64) *float64 {
	if v == nil {
		return cur
	}
	if cur == nil || *v > *cur {
		return ptr(*v)
	}
	return cur
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// MachineReport sums up one machine's points (in time order).
func MachineReport(m protocol.LoadTestMachine, points []protocol.LoadTestPoint) protocol.LoadTestMachineReport {
	r := protocol.LoadTestMachineReport{MachineID: m.ID, Name: m.Name, Samples: len(points)}
	if len(points) == 0 {
		return r
	}
	// The kernel's count of accepted connections when the agent reads it:
	// it counts every connection, while the port's count only sees the ones
	// still open at a 1-second snapshot (a load test's connections often
	// last milliseconds). On a load-test target the tested service is
	// nearly all of it. The port's count only when that's all there is.
	for _, p := range points {
		if p.AcceptsPerSec != nil {
			r.RateSource = protocol.RateFromMachine
			break
		}
		if p.NewPerSec != nil {
			r.RateSource = protocol.RateFromPort
		}
	}
	var drops *float64
	for i, p := range points {
		if v := rate(p, r.RateSource); v != nil && (r.PeakNewPerSec == nil || *v > *r.PeakNewPerSec) {
			r.PeakNewPerSec = ptr(*v)
			r.AtPeak = &points[i]
		}
		if p.Established != nil && (r.MaxEstablished == nil || *p.Established > *r.MaxEstablished) {
			r.MaxEstablished = ptr(*p.Established)
		}
		r.MaxCPUPercent = maxPtr(r.MaxCPUPercent, p.CPUPercent)
		r.MaxMemUsedPercent = maxPtr(r.MaxMemUsedPercent, p.MemUsedPercent)
		r.MaxRxBytesPerSec = math.Max(r.MaxRxBytesPerSec, p.RxBytesPerSec)
		r.MaxTxBytesPerSec = math.Max(r.MaxTxBytesPerSec, p.TxBytesPerSec)
		if p.ListenDropsPerSec != nil {
			drops = ptr(0.0)
		}
	}
	if drops != nil {
		for _, p := range points {
			if p.ListenDropsPerSec != nil {
				*drops += *p.ListenDropsPerSec // each sample covers about a second
			}
		}
		r.ListenDrops = ptr(round1(*drops))
	}
	r.SustainedNewPerSec = sustained(points, r.RateSource)
	r.Saturation = saturation(points, r.RateSource)
	return r
}

// window yields every run of n consecutive points spanning no more than
// n+2 seconds (a gap of a few lost samples is fine, a pause is not).
func windows(points []protocol.LoadTestPoint, n int, fn func(w []protocol.LoadTestPoint) bool) {
	maxSpan := time.Duration(n+2) * time.Second
	for i := 0; i+n <= len(points); i++ {
		w := points[i : i+n]
		if w[n-1].At.Sub(w[0].At) > maxSpan {
			continue
		}
		if fn(w) {
			return
		}
	}
}

func avgRate(w []protocol.LoadTestPoint, source string) *float64 {
	sum, k := 0.0, 0
	for _, p := range w {
		if v := rate(p, source); v != nil {
			sum += *v
			k++
		}
	}
	if k == 0 {
		return nil
	}
	return ptr(round1(sum / float64(k)))
}

// sustained: the best average rate over LoadTestSustainSeconds.
func sustained(points []protocol.LoadTestPoint, source string) *float64 {
	var best *float64
	windows(points, protocol.LoadTestSustainSeconds, func(w []protocol.LoadTestPoint) bool {
		// Every second must have a rate, or it isn't a sustained one.
		for _, p := range w {
			if rate(p, source) == nil {
				return false
			}
		}
		best = maxPtr(best, avgRate(w, source))
		return false
	})
	return best
}

// saturation: the first LoadTestSaturateSeconds during which a limit held
// every second. CPU first, then memory, connection tracking, listen-queue drops, when
// several start in the same window.
func saturation(points []protocol.LoadTestPoint, source string) *protocol.LoadTestSaturation {
	held := func(w []protocol.LoadTestPoint, ok func(p protocol.LoadTestPoint) bool) bool {
		for _, p := range w {
			if !ok(p) {
				return false
			}
		}
		return true
	}
	checks := []struct {
		limit string
		ok    func(p protocol.LoadTestPoint) bool
	}{
		{protocol.LimitCPU, func(p protocol.LoadTestPoint) bool { return p.CPUPercent != nil && *p.CPUPercent >= CPULimit }},
		{protocol.LimitMemory, func(p protocol.LoadTestPoint) bool {
			return p.MemUsedPercent != nil && *p.MemUsedPercent >= MemoryLimit
		}},
		{protocol.LimitConntrack, func(p protocol.LoadTestPoint) bool {
			return p.ConntrackCount != nil && p.ConntrackMax != nil && *p.ConntrackMax > 0 &&
				float64(*p.ConntrackCount) >= ConntrackLimit*float64(*p.ConntrackMax)
		}},
		{protocol.LimitListenQueue, func(p protocol.LoadTestPoint) bool { return p.ListenDropsPerSec != nil && *p.ListenDropsPerSec > 0 }},
	}
	var out *protocol.LoadTestSaturation
	windows(points, protocol.LoadTestSaturateSeconds, func(w []protocol.LoadTestPoint) bool {
		for _, c := range checks {
			if !held(w, c.ok) {
				continue
			}
			s := &protocol.LoadTestSaturation{Limit: c.limit, At: w[0].At, NewPerSec: avgRate(w, source)}
			var cpu, mem []float64
			for _, p := range w {
				if p.CPUPercent != nil {
					cpu = append(cpu, *p.CPUPercent)
				}
				if p.MemUsedPercent != nil {
					mem = append(mem, *p.MemUsedPercent)
				}
			}
			s.CPUPercent, s.MemUsedPercent = mean(cpu), mean(mem)
			if c.limit == protocol.LimitConntrack {
				s.ConntrackMax = w[len(w)-1].ConntrackMax
				// A full table drops new connections, so the rate collapses
				// while it holds: the rate that filled it is the one before.
				s.NewPerSec = peakBefore(points, w[0].At, source)
			}
			out = s
			return true
		}
		return false
	})
	return out
}

func mean(v []float64) *float64 {
	if len(v) == 0 {
		return nil
	}
	s := 0.0
	for _, x := range v {
		s += x
	}
	return ptr(round1(s / float64(len(v))))
}

// peakBefore: the highest one-second rate in the LoadTestSaturateSeconds up
// to and including at.
func peakBefore(points []protocol.LoadTestPoint, at time.Time, source string) *float64 {
	from := at.Add(-protocol.LoadTestSaturateSeconds * time.Second)
	var best *float64
	for _, p := range points {
		if p.At.Before(from) || p.At.After(at) {
			continue
		}
		best = maxPtr(best, rate(p, source))
	}
	return best
}
