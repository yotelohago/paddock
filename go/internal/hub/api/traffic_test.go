package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/yotelohago/paddock/go/internal/hub/traffic"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestLiveTrafficEndToEnd(t *testing.T) {
	h := newHarness(t)
	if code := h.do("POST", "/api/v1/traffic/watch", adminToken, protocol.TrafficWatchRequest{MachineIDs: []string{}, Ports: []int{}}, nil); code != 404 {
		t.Fatalf("without the manager: %d", code)
	}
	mgr := &traffic.Manager{Send: h.api.Agents.Send, Connected: h.api.Agents.Connected, Bus: h.api.Bus, Now: h.clock.Now}
	h.api.Traffic = mgr
	h.api.Agents.OnTraffic = func(id string, s protocol.TrafficSample) { mgr.Sample(id, s) }

	enr := enrollMachine(t, h, "HW-T1")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.3.0", Hostname: "web-01", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	evs := h.dial("/api/v1/events", adminToken)
	defer evs.CloseNow()

	var resp protocol.TrafficWatchResponse
	req := protocol.TrafficWatchRequest{MachineIDs: []string{enr.AgentID, "aws:i-0123456789abcdef0", "01JNOSUCHMACHINE000000000"}, Ports: []int{443}}
	if code := h.do("POST", "/api/v1/traffic/watch", adminToken, req, &resp); code != 200 {
		t.Fatalf("watch: %d", code)
	}
	if len(resp.Watching) != 1 || resp.Unavailable["aws:i-0123456789abcdef0"] != "no Paddock agent" || resp.Unavailable["01JNOSUCHMACHINE000000000"] != "no such machine" {
		t.Fatalf("response %+v", resp)
	}
	var tw protocol.TrafficWatch
	readUntil(t, agent, protocol.TypeTrafficWatch, &tw)
	if tw.Seconds != 30 || len(tw.Ports) != 1 || tw.Ports[0] != 443 {
		t.Fatalf("agent got %+v", tw)
	}
	accepts := 1840.0
	send(t, agent, protocol.TypeTrafficSample, protocol.TrafficSample{SampledAt: time.Now(), RxBytesPerSec: 1250000, TxBytesPerSec: 18400000,
		AcceptsPerSec: &accepts, Ports: []protocol.PortTraffic{{Port: 443, Established: 312}}})
	var mt protocol.MachineTraffic
	nextEvent(t, evs, protocol.TypeMachineTraffic, &mt)
	if mt.MachineID != enr.AgentID || mt.Sample.TxBytesPerSec != 18400000 || *mt.Sample.AcceptsPerSec != 1840 {
		t.Fatalf("event %+v", mt)
	}
	// Sent on the agent's (real) clock, relayed on the hub's (fake) one.
	if d := mt.Sample.SampledAt.Sub(h.clock.Now()); d < -5*time.Second || d > 5*time.Second {
		t.Fatalf("sampledAt not on the hub's clock: off by %v", d)
	}
	// Stopping the watch tells the agent to stop.
	h.do("POST", "/api/v1/traffic/watch", adminToken, protocol.TrafficWatchRequest{MachineIDs: []string{}, Ports: []int{}}, nil)
	readUntil(t, agent, protocol.TypeTrafficWatch, &tw)
	if tw.Seconds != 0 {
		t.Fatalf("stop: %+v", tw)
	}
	if code := h.do("POST", "/api/v1/traffic/watch", adminToken, protocol.TrafficWatchRequest{MachineIDs: []string{"x"}, Ports: []int{70000}}, nil); code != 400 {
		t.Fatalf("bad port: %d", code)
	}
}

func TestTrafficHistoryEndpoint(t *testing.T) {
	h := newHarness(t)
	agg := &traffic.Aggregator{Store: h.st, Now: h.clock.Now}
	h.api.TrafficHistory = agg
	h.api.Agents.OnCounters = agg.Heartbeat
	enr := enrollMachine(t, h, "HW-T2")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.3.0", Hostname: "web-02", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	// Agent timestamps are corrected by the skew between the envelope's real
	// time and the hub's (fake) clock: base them on real time.
	t0 := time.Now().Add(-10 * time.Minute)
	for i, c := range []uint64{0, 15_000_000, 30_000_000} {
		send(t, agent, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: int64(i + 1), SampledAt: t0.Add(time.Duration(i) * 15 * time.Second),
			MemoryPressure: "normal", Net: &protocol.NetCounters{Interfaces: []protocol.InterfaceCounters{{Name: "eth0", RxBytes: c, TxBytes: c / 10}}}})
	}
	var hist protocol.TrafficHistory
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.do("GET", "/api/v1/machines/"+enr.AgentID+"/traffic?hours=1", adminToken, nil, &hist)
		if len(hist.Points) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(hist.Points) == 0 {
		b, _ := json.Marshal(hist)
		t.Fatalf("no points: %s", b)
	}
	var rx float64
	for _, p := range hist.Points {
		rx = max(rx, p.RxBytesPerSec)
	}
	if rx != 1_000_000 {
		t.Fatalf("points %+v", hist.Points)
	}
	if code := h.do("GET", "/api/v1/machines/"+enr.AgentID+"/traffic?hours=0", adminToken, nil, nil); code != 400 {
		t.Fatalf("hours=0: %d", code)
	}
	if code := h.do("GET", "/api/v1/machines/nope/traffic", adminToken, nil, nil); code != 404 {
		t.Fatalf("unknown machine: %d", code)
	}
}

// sendAt sends with the envelope stamped at ts (an agent whose clock is off).
func sendAt(t *testing.T, c *websocket.Conn, ts time.Time, typ string, payload any) {
	t.Helper()
	env, _ := protocol.NewEnvelope(typ, ts, payload)
	b, _ := json.Marshal(env)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

// An agent clock that drifts after hello: heartbeats re-measure the offset,
// so live samples stay on the hub's clock.
func TestLiveTrafficFollowsClockDrift(t *testing.T) {
	h := newHarness(t)
	mgr := &traffic.Manager{Send: h.api.Agents.Send, Connected: h.api.Agents.Connected, Bus: h.api.Bus, Now: h.clock.Now}
	h.api.Traffic = mgr
	h.api.Agents.OnTraffic = func(id string, s protocol.TrafficSample) { mgr.Sample(id, s) }
	enr := enrollMachine(t, h, "HW-DRIFT")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.3.0", Hostname: "vm", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	evs := h.dial("/api/v1/events", adminToken)
	defer evs.CloseNow()
	h.do("POST", "/api/v1/traffic/watch", adminToken, protocol.TrafficWatchRequest{MachineIDs: []string{enr.AgentID}, Ports: []int{}}, nil)

	// The agent's clock is now 3 minutes behind what it was at hello.
	agentNow := time.Now().Add(-3 * time.Minute)
	sendAt(t, agent, agentNow, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: 1, SampledAt: agentNow, MemoryPressure: "normal"})
	sendAt(t, agent, agentNow, protocol.TypeTrafficSample, protocol.TrafficSample{SampledAt: agentNow, RxBytesPerSec: 1})
	var mt protocol.MachineTraffic
	nextEvent(t, evs, protocol.TypeMachineTraffic, &mt)
	if d := mt.Sample.SampledAt.Sub(h.clock.Now()); d < -5*time.Second || d > 5*time.Second {
		t.Fatalf("drift not followed: off by %v", d)
	}
}
