package api

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestProcessListEndpoint(t *testing.T) {
	h := newHarness(t)
	enr := enrollMachine(t, h, "HW-P1")
	path := "/api/v1/machines/" + enr.AgentID + "/processes"
	if code := h.do("GET", path, adminToken, nil, nil); code != 409 {
		t.Fatalf("not connected: %d", code)
	}
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.3.0", Hostname: "db-01", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)

	// The agent answers the request it gets, with its id.
	go func() {
		var req protocol.ProcessListRequest
		readUntil(t, agent, protocol.TypeProcessListRequest, &req)
		// A wrong id first: ignored.
		send(t, agent, protocol.TypeProcessList, protocol.ProcessList{RequestID: "not-asked", SampledAt: time.Now()})
		send(t, agent, protocol.TypeProcessList, protocol.ProcessList{RequestID: req.RequestID, SampledAt: time.Now(),
			Totals:    protocol.ProcessTotals{Count: 1, Running: 1, Users: 1, CPUPercent: 12.5},
			Processes: []protocol.ProcessInfo{{PID: 42, Name: "postgres", User: "postgres", State: "running", CPUPercent: 50, MemBytes: 1 << 20}}})
	}()
	var l protocol.ProcessList
	if code := h.do("GET", path, adminToken, nil, &l); code != 200 {
		t.Fatalf("list: %d", code)
	}
	if l.MachineID != enr.AgentID || len(l.Processes) != 1 || l.Processes[0].Name != "postgres" || l.Totals.CPUPercent != 12.5 {
		t.Fatalf("%+v", l)
	}

	// An agent that never answers (an older one): 504, quickly.
	old := processWait
	processWait = 300 * time.Millisecond
	defer func() { processWait = old }()
	if code := h.do("GET", path, adminToken, nil, nil); code != 504 {
		t.Fatalf("no answer: %d", code)
	}
	if code := h.do("GET", path, "", nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
}
