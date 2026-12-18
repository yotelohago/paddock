package api

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/loadtest"
	"github.com/yotelohago/paddock/go/internal/hub/traffic"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func loadTestHarness(t *testing.T) (*harness, *traffic.Manager, *loadtest.Recorder) {
	h := newHarness(t)
	mgr := &traffic.Manager{Send: h.api.Agents.Send, Connected: h.api.Agents.Connected, Bus: h.api.Bus, Now: h.clock.Now}
	rec := &loadtest.Recorder{Store: h.st, Traffic: mgr, Bus: h.api.Bus, Now: h.clock.Now,
		NewID: func() string { return protocol.NewULID(time.Now()) }}
	h.api.Traffic, h.api.LoadTests = mgr, rec
	h.api.Agents.OnTraffic = func(id string, s protocol.TrafficSample) {
		if mgr.Sample(id, s) {
			rec.Sample(id, s)
		}
	}
	return h, mgr, rec
}

func TestLoadTestRecordEndToEnd(t *testing.T) {
	h, _, rec := loadTestHarness(t)
	enr := enrollMachine(t, h, "HW-LT1")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.3.0", Hostname: "web-01", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	evs := h.dial("/api/v1/events", adminToken)
	defer evs.CloseNow()

	// Bad requests: aws instances, unknown machines, bad ports.
	for _, req := range []protocol.LoadTestStartRequest{
		{Name: "x", MachineIDs: []string{"aws:i-0123456789abcdef0"}, Port: 443},
		{Name: "x", MachineIDs: []string{"01JNOSUCHMACHINE000000000"}, Port: 443},
		{Name: "x", MachineIDs: []string{enr.AgentID}, Port: 0},
		{Name: " ", MachineIDs: []string{enr.AgentID}, Port: 443},
		{Name: "x", MachineIDs: []string{enr.AgentID}, Port: 443, MaxMinutes: 121},
	} {
		if code := h.do("POST", "/api/v1/loadtests", adminToken, req, nil); code != 400 {
			t.Fatalf("%+v: %d", req, code)
		}
	}

	var lt protocol.LoadTest
	if code := h.do("POST", "/api/v1/loadtests", adminToken, protocol.LoadTestStartRequest{Name: " api ", MachineIDs: []string{enr.AgentID}, Port: 443, MaxMinutes: 10}, &lt); code != 201 {
		t.Fatalf("start: %d", code)
	}
	if !lt.Recording || lt.Name != "api" || len(lt.Machines) != 1 || lt.Machines[0].Name != "HW-LT1" || !lt.EndsBy.Equal(lt.StartedAt.Add(10*time.Minute)) {
		t.Fatalf("started %+v", lt)
	}
	var ch protocol.LoadTestChanged
	nextEvent(t, evs, protocol.TypeLoadTestChanged, &ch)
	if ch.Test.ID != lt.ID || !ch.Test.Recording {
		t.Fatalf("event %+v", ch)
	}
	// The agent is told to stream, with the port.
	var tw protocol.TrafficWatch
	readUntil(t, agent, protocol.TypeTrafficWatch, &tw)
	if tw.Seconds != 30 || len(tw.Ports) != 1 || tw.Ports[0] != 443 {
		t.Fatalf("agent got %+v", tw)
	}
	// Ten seconds of samples; CPU saturates for the last six.
	base := time.Now()
	for i := 0; i < 10; i++ {
		cpu, n := 50.0, float64(100*i)
		if i >= 4 {
			cpu = 96
		}
		send(t, agent, protocol.TypeTrafficSample, protocol.TrafficSample{SampledAt: base.Add(time.Duration(i) * time.Second),
			RxBytesPerSec: 1000, TxBytesPerSec: 9000, CPUPercent: &cpu, Ports: []protocol.PortTraffic{{Port: 443, Established: i, NewPerSec: &n}}})
	}
	// Wait until the hub has them all.
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := rec.Get(context.Background(), lt.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Samples == 10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("samples %d", got.Samples)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A report while recording.
	var rep protocol.LoadTestReport
	if code := h.do("GET", "/api/v1/loadtests/"+lt.ID, adminToken, nil, &rep); code != 200 {
		t.Fatalf("report: %d", code)
	}
	m := rep.Machines[0]
	if m.Samples != 10 || *m.PeakNewPerSec != 900 || m.RateSource != "port" || m.Saturation == nil || m.Saturation.Limit != "cpu" || *m.Saturation.NewPerSec != 600 {
		t.Fatalf("report %+v sat %+v", m, m.Saturation)
	}

	// Stop: the agent is released; stopping again is harmless.
	var stopped protocol.LoadTest
	if code := h.do("POST", "/api/v1/loadtests/"+lt.ID+"/stop", adminToken, nil, &stopped); code != 200 || stopped.Recording || stopped.StopReason != "stopped" || stopped.Samples != 10 {
		t.Fatalf("stop: %d %+v", code, stopped)
	}
	readUntil(t, agent, protocol.TypeTrafficWatch, &tw)
	if tw.Seconds != 0 {
		t.Fatalf("agent not released: %+v", tw)
	}
	if code := h.do("POST", "/api/v1/loadtests/"+lt.ID+"/stop", adminToken, nil, &stopped); code != 200 || stopped.Recording {
		t.Fatalf("stop again: %d", code)
	}
	// Samples after the stop aren't kept.
	send(t, agent, protocol.TypeTrafficSample, protocol.TrafficSample{SampledAt: time.Now(), RxBytesPerSec: 1})
	var samples protocol.LoadTestSamples
	if code := h.do("GET", "/api/v1/loadtests/"+lt.ID+"/samples", adminToken, nil, &samples); code != 200 || len(samples.Series) != 1 || len(samples.Series[0].Points) != 10 {
		t.Fatalf("samples: %d %+v", code, samples)
	}
	if p := samples.Series[0].Points[9]; *p.Established != 9 || *p.NewPerSec != 900 || p.TxBytesPerSec != 9000 {
		t.Fatalf("point %+v", p)
	}

	var list protocol.LoadTestList
	if code := h.do("GET", "/api/v1/loadtests", adminToken, nil, &list); code != 200 || len(list.Tests) != 1 {
		t.Fatalf("list: %d %+v", code, list)
	}
	if code := h.do("DELETE", "/api/v1/loadtests/"+lt.ID, adminToken, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code := h.do("GET", "/api/v1/loadtests/"+lt.ID, adminToken, nil, nil); code != 404 {
		t.Fatalf("after delete: %d", code)
	}
	if code := h.do("DELETE", "/api/v1/loadtests/"+lt.ID, adminToken, nil, nil); code != 404 {
		t.Fatalf("delete again: %d", code)
	}
}

func TestLoadTestLimitsTimeoutAndResume(t *testing.T) {
	h, mgr, rec := loadTestHarness(t)
	enr := enrollMachine(t, h, "HW-LT2")
	ctx := context.Background()
	var ids []string
	for i := 0; i < protocol.MaxRunningLoadTests; i++ {
		var lt protocol.LoadTest
		if code := h.do("POST", "/api/v1/loadtests", adminToken, protocol.LoadTestStartRequest{Name: fmt.Sprint("t", i), MachineIDs: []string{enr.AgentID}, Port: 80, MaxMinutes: 1 + i}, &lt); code != 201 {
			t.Fatalf("start %d: %d", i, code)
		}
		ids = append(ids, lt.ID)
	}
	if code := h.do("POST", "/api/v1/loadtests", adminToken, protocol.LoadTestStartRequest{Name: "one too many", MachineIDs: []string{enr.AgentID}, Port: 80}, nil); code != 409 {
		t.Fatalf("4th: %d", code)
	}
	// After 90 s the 1-minute one ended at its limit, exactly at it.
	h.clock.Advance(90 * time.Second)
	rec.Tick(ctx)
	first, _ := rec.Get(ctx, ids[0])
	if first.Recording || first.StopReason != protocol.LoadTestTimeLimit || !first.EndedAt.Equal(first.EndsBy) {
		t.Fatalf("time limit: %+v", first)
	}
	// A new hub process resumes the others; one whose limit passed while it
	// was down ends at the limit.
	h.clock.Advance(60 * time.Second) // now 150 s: t1 (2 min) is over, t2 (3 min) isn't
	rec2 := &loadtest.Recorder{Store: h.st, Traffic: mgr, Now: h.clock.Now, NewID: func() string { return protocol.NewULID(time.Now()) }}
	if err := rec2.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	second, _ := rec2.Get(ctx, ids[1])
	third, _ := rec2.Get(ctx, ids[2])
	if second.Recording || second.StopReason != protocol.LoadTestTimeLimit || !third.Recording {
		t.Fatalf("resume: %+v / %+v", second, third)
	}
	if _, err := rec2.Stop(ctx, ids[2], protocol.LoadTestStopped); err != nil {
		t.Fatalf("stop resumed: %v", err)
	}
}
