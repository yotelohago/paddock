package loadtest

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func f(v float64) *float64 { return &v }

var t0 = time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)

// ramp: connection rate rises 10/s each second, CPU follows rate/20 (so it
// passes 90% at 1,800 conn/s), memory flat.
func ramp(n int) []protocol.LoadTestPoint {
	var out []protocol.LoadTestPoint
	for i := 0; i < n; i++ {
		r := float64(i * 10)
		est := i * 2
		out = append(out, protocol.LoadTestPoint{At: t0.Add(time.Duration(i) * time.Second), NewPerSec: f(r), Established: &est,
			AcceptsPerSec: f(r + 5), ListenDropsPerSec: f(0), CPUPercent: f(min(r/20, 100)), MemUsedPercent: f(40),
			RxBytesPerSec: r * 1000, TxBytesPerSec: r * 9000})
	}
	return out
}

func TestReportPeakSustainedSaturation(t *testing.T) {
	r := MachineReport(protocol.LoadTestMachine{ID: "m1", Name: "web-1"}, ramp(200))
	if r.Samples != 200 || r.RateSource != protocol.RateFromMachine {
		t.Fatalf("%+v", r)
	}
	if *r.PeakNewPerSec != 1995 || !r.AtPeak.At.Equal(t0.Add(199*time.Second)) || *r.AtPeak.CPUPercent != 99.5 {
		t.Fatalf("peak %v at %+v", *r.PeakNewPerSec, r.AtPeak)
	}
	// Best 30-s window: seconds 170–199, mean accept rate 1850.
	if *r.SustainedNewPerSec != 1850 {
		t.Fatalf("sustained %v", *r.SustainedNewPerSec)
	}
	// CPU ≥ 90% from second 180 (rate 1800); five seconds held → 180..184.
	s := r.Saturation
	if s == nil || s.Limit != protocol.LimitCPU || !s.At.Equal(t0.Add(180*time.Second)) || *s.NewPerSec != 1825 {
		t.Fatalf("saturation %+v", s)
	}
	if *r.MaxCPUPercent != 99.5 || *r.MaxMemUsedPercent != 40 || *r.MaxEstablished != 398 || *r.ListenDrops != 0 || r.MaxTxBytesPerSec != 1990*9000 {
		t.Fatalf("maxima %+v", r)
	}
}

func TestReportMachineWideAndListenQueue(t *testing.T) {
	pts := ramp(40)
	for i := range pts {
		pts[i].NewPerSec, pts[i].Established = nil, nil // port counts unreadable
		pts[i].CPUPercent = f(30)
	}
	// Drops for 4 s (not enough), a gap, then 5 s in a row.
	for _, i := range []int{10, 11, 12, 13, 20, 21, 22, 23, 24} {
		pts[i].ListenDropsPerSec = f(3)
	}
	r := MachineReport(protocol.LoadTestMachine{ID: "m1"}, pts)
	if r.RateSource != protocol.RateFromMachine || *r.PeakNewPerSec != 395 || r.MaxEstablished != nil {
		t.Fatalf("%+v", r)
	}
	if r.Saturation == nil || r.Saturation.Limit != protocol.LimitListenQueue || !r.Saturation.At.Equal(t0.Add(20*time.Second)) {
		t.Fatalf("saturation %+v", r.Saturation)
	}
	if *r.ListenDrops != 27 {
		t.Fatalf("drops %v", *r.ListenDrops)
	}
}

func TestReportNoLimitGapsAndEmpty(t *testing.T) {
	pts := ramp(20) // CPU stays under 1%; shorter than a sustain window
	r := MachineReport(protocol.LoadTestMachine{ID: "m1"}, pts)
	if r.Saturation != nil || r.SustainedNewPerSec != nil {
		t.Fatalf("%+v", r)
	}
	// A pause in the middle: no window spans it.
	var gapped []protocol.LoadTestPoint
	for i, p := range ramp(40) {
		if i >= 20 {
			p.At = p.At.Add(time.Minute)
		}
		gapped = append(gapped, p)
	}
	if r := MachineReport(protocol.LoadTestMachine{ID: "m1"}, gapped); r.SustainedNewPerSec != nil {
		t.Fatalf("sustained across a pause: %v", *r.SustainedNewPerSec)
	}
	// No kernel count (an agent that can't read it): the port's count.
	portOnly := ramp(40)
	for i := range portOnly {
		portOnly[i].AcceptsPerSec = nil
	}
	if r := MachineReport(protocol.LoadTestMachine{ID: "m1"}, portOnly); r.RateSource != protocol.RateFromPort || *r.PeakNewPerSec != 390 {
		t.Fatalf("port fallback %+v", r)
	}
	if r := MachineReport(protocol.LoadTestMachine{ID: "m1", Name: "x"}, nil); r.Samples != 0 || r.PeakNewPerSec != nil || r.RateSource != "" {
		t.Fatalf("empty %+v", r)
	}
}

func TestReportConntrackFull(t *testing.T) {
	pts := ramp(40)
	full, size := uint64(7500), uint64(7680)
	half := uint64(3000)
	for i := range pts {
		pts[i].CPUPercent = f(30)
		pts[i].ConntrackMax = &size
		if i >= 12 {
			pts[i].ConntrackCount = &full // ≥ 95%
		} else {
			pts[i].ConntrackCount = &half
		}
	}
	r := MachineReport(protocol.LoadTestMachine{ID: "m1"}, pts)
	s := r.Saturation
	// The rate that filled it: the peak of seconds 7–12 (accepts = 10*i+5), not the collapse after.
	if s == nil || s.Limit != protocol.LimitConntrack || !s.At.Equal(t0.Add(12*time.Second)) || s.ConntrackMax == nil || *s.ConntrackMax != 7680 || *s.NewPerSec != 125 {
		t.Fatalf("saturation %+v", s)
	}
	// Without the table's size (not Linux): never this limit.
	for i := range pts {
		pts[i].ConntrackMax = nil
	}
	if r := MachineReport(protocol.LoadTestMachine{ID: "m1"}, pts); r.Saturation != nil {
		t.Fatalf("no size: %+v", r.Saturation)
	}
}
