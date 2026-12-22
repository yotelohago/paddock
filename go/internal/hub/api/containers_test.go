package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestContainerEndpoints(t *testing.T) {
	h := newHarness(t)
	enr := enrollMachine(t, h, "HW-C1")
	base := "/api/v1/machines/" + enr.AgentID + "/containers"
	if code := h.do("GET", base, adminToken, nil, nil); code != 409 {
		t.Fatalf("not connected: %d", code)
	}
	if code := h.do("GET", base+"?engine=lxc", adminToken, nil, nil); code != 400 {
		t.Fatalf("bad engine: %d", code)
	}
	if code := h.do("GET", base+"/-x/logs?engine=docker", adminToken, nil, nil); code != 400 {
		t.Fatalf("bad container: %d", code)
	}
	if code := h.do("GET", base+"/web/logs?engine=docker&tail=9999", adminToken, nil, nil); code != 400 {
		t.Fatalf("bad tail: %d", code)
	}
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.5.0", Hostname: "docker-01", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)

	answer := func(check func(protocol.ContainerRequest) protocol.ContainerResponse) {
		go func() {
			var req protocol.ContainerRequest
			readUntil(t, agent, protocol.TypeContainerRequest, &req)
			send(t, agent, protocol.TypeContainerResponse, protocol.ContainerResponse{RequestID: "not-asked", SampledAt: time.Now()})
			r := check(req)
			r.RequestID = req.RequestID
			send(t, agent, protocol.TypeContainerResponse, r)
		}()
	}
	answer(func(req protocol.ContainerRequest) protocol.ContainerResponse {
		if req.Op != "overview" || !req.Stats || req.Engine != "docker" {
			t.Errorf("req %+v", req)
		}
		return protocol.ContainerResponse{SampledAt: time.Now(), Engines: []protocol.ContainerEngine{{ID: "docker", Kind: "docker", Running: 1}},
			Containers: []protocol.Container{{Engine: "docker", ID: "abc", Name: "web", Image: "nginx", State: "running", CreatedAt: time.Now()}}}
	})
	var ov protocol.ContainerResponse
	if code := h.do("GET", base+"?engine=docker&stats=1", adminToken, nil, &ov); code != 200 {
		t.Fatalf("overview: %d", code)
	}
	if ov.MachineID != enr.AgentID || len(ov.Containers) != 1 || ov.Containers[0].Name != "web" {
		t.Fatalf("%+v", ov)
	}

	answer(func(req protocol.ContainerRequest) protocol.ContainerResponse {
		if req.Op != "logs" || req.Container != "web" || req.Tail != 50 || req.Since != nil {
			t.Errorf("req %+v", req)
		}
		return protocol.ContainerResponse{SampledAt: time.Now(), Logs: &protocol.ContainerLogs{Container: "web", Lines: []protocol.ContainerLogLine{{Stream: "stdout", Text: "hi"}}}}
	})
	var lg protocol.ContainerResponse
	if code := h.do("GET", base+"/web/logs?engine=docker&tail=50", adminToken, nil, &lg); code != 200 || lg.Logs == nil || lg.Logs.Lines[0].Text != "hi" || lg.Engines == nil {
		t.Fatalf("logs: %d %+v", code, lg)
	}
	answer(func(req protocol.ContainerRequest) protocol.ContainerResponse {
		if req.Since == nil {
			t.Errorf("since missing")
		}
		return protocol.ContainerResponse{SampledAt: time.Now(), Logs: &protocol.ContainerLogs{Container: "web", Lines: []protocol.ContainerLogLine{}}}
	})
	if code := h.do("GET", base+"/web/logs?engine=docker&since=2026-12-20T16:53:44.312488135Z", adminToken, nil, &lg); code != 200 {
		t.Fatalf("follow: %d", code)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	n := 0
	for _, a := range audit {
		if a.Action == "container.logs" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("opening logs is audited once, follow-ups aren't: %d", n)
	}

	old := containerWait
	containerWait = 300 * time.Millisecond
	defer func() { containerWait = old }()
	if code := h.do("GET", base, adminToken, nil, nil); code != 504 {
		t.Fatalf("no answer: %d", code)
	}
}

func TestContainerCommandArgsCheckedByHub(t *testing.T) {
	h := newHarness(t)
	signer := newSigner(t)
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: signer.pub, DeviceName: "Test Mac"}, &pr); c != 201 {
		t.Fatalf("pair: %d", c)
	}
	m := enrollMachine(t, h, "HW-CC")
	agent := h.dial("/agent/v1/connect", m.AgentToken)
	defer agent.CloseNow()
	time.Sleep(50 * time.Millisecond)
	batch := func(id, args string) protocol.Signed {
		now := h.clock.Now()
		return signer.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: testHubID,
			Targets: []protocol.Target{{MachineID: m.AgentID, CommandID: id}}, Kind: protocol.KindContainer, Args: json.RawMessage(args),
			RunAs: "root", TimeoutSec: 300, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
	}
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch("C-BAD", `{"engine":"docker","action":"start","container":"--rm"}`)}, nil); c != 400 {
		t.Fatalf("bad args: %d", c)
	}
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch("C-OK", `{"engine":"docker","action":"restart","container":"web"}`)}, nil); c != 201 {
		t.Fatalf("create: %d", c)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", pr.AdminToken, nil, &audit)
	if len(audit) == 0 || audit[0].Summary == nil || !strings.HasPrefix(*audit[0].Summary, "restart web on docker") {
		t.Fatalf("audit %+v", audit)
	}
}
