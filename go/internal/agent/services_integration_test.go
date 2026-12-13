package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// servicePlatform is fakePlatform plus services whose state the test changes.
type servicePlatform struct {
	fakePlatform
	mu    sync.Mutex
	state map[string]platform.ServiceStatus
}

func (p *servicePlatform) set(name, state string, pid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.state[name] = platform.ServiceStatus{State: state, PID: pid}
}

func (p *servicePlatform) ServiceStates(_ context.Context, names []string) (map[string]platform.ServiceStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]platform.ServiceStatus{}
	for _, n := range names {
		if s, ok := p.state[n]; ok {
			out[n] = s
		} else {
			out[n] = platform.ServiceStatus{State: protocol.ServiceRemoved}
		}
	}
	return out, nil
}

func (p *servicePlatform) ProcessCPU(context.Context, int) (time.Duration, bool) { return 0, false }

// A service rule makes the hub tell the agent to watch the service; the
// agent reports it in heartbeats; the alarm fires while it's stopped and
// clears when it runs again.
func TestServiceAlarmEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	defer startHub(t, addr, db)()

	admin := func(method, path, body string, out any) int {
		req, _ := http.NewRequest(method, "https://"+addr+path, jsonBody(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := hubClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	var et protocol.EnrollmentTokenResponse
	admin("POST", "/api/v1/enrollment-tokens", `{"uses":1,"expiresInHours":1}`, &et)

	sp := &servicePlatform{state: map[string]platform.ServiceStatus{"web.service": {State: "running", PID: 100}}}
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	creds, err := agent.Enroll(context.Background(), paths, pinnedConfig(), "https://"+addr, et.Token, nil, sp)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	cfg.HeartbeatIntervalSec = 1
	a, err := agent.New(cfg, paths, sp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { stop(); <-done }()

	machine := func() protocol.Machine {
		var d protocol.MachineDetail
		adminGet(t, addr, "/api/v1/machines/"+creds.AgentID, &d)
		return d.Machine
	}
	waitFor(t, 10*time.Second, func() bool { return machine().Status == "online" })

	// Invalid rules are refused.
	if code := admin("POST", "/api/v1/alarm-rules", `{"metric":"service","op":">=","threshold":1,"forSec":0,"severity":"critical","enabled":true,"target":"web.service","states":["stopped"]}`, nil); code != 400 {
		t.Fatalf("fleet-wide service rule: %d", code)
	}
	var rule protocol.AlarmRule
	if code := admin("POST", "/api/v1/alarm-rules", `{"machineId":"`+creds.AgentID+`","metric":"service","op":">=","threshold":1,"forSec":0,"severity":"critical","enabled":true,"target":"web.service","states":["stopped","failed","removed"]}`, &rule); code != 201 {
		t.Fatalf("create rule: %d", code)
	}

	state := func() string {
		for _, s := range machine().Services {
			if s.Name == "web.service" {
				return s.State
			}
		}
		return ""
	}
	waitFor(t, 10*time.Second, func() bool { return state() == "running" })

	alarms := func() []protocol.Alarm {
		var list []protocol.Alarm
		adminGet(t, addr, "/api/v1/alarms", &list)
		return list
	}
	sp.set("web.service", "stopped", 0)
	waitFor(t, 25*time.Second, func() bool {
		l := alarms()
		return len(l) == 1 && l[0].State == protocol.AlarmFiring && l[0].Target != nil && *l[0].Target == "web.service"
	})

	sp.set("web.service", "running", 101)
	waitFor(t, 25*time.Second, func() bool { return len(alarms()) == 0 })

	// Deleting the rule stops the reports.
	admin("DELETE", "/api/v1/alarm-rules/"+rule.ID, "", nil)
	waitFor(t, 10*time.Second, func() bool { return len(machine().Services) == 0 })

	// A local port: fires while nothing listens, clears when something does.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if code := admin("POST", "/api/v1/alarm-rules", fmt.Sprintf(`{"machineId":%q,"metric":"port","op":">=","threshold":1,"forSec":0,"severity":"critical","enabled":true,"target":"%d"}`, creds.AgentID, port), nil); code != 201 {
		t.Fatalf("port rule: %d", code)
	}
	waitFor(t, 25*time.Second, func() bool { l := alarms(); return len(l) == 1 && l[0].Metric == "port" })
	l, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	waitFor(t, 25*time.Second, func() bool { return len(alarms()) == 0 })

	// A file that stops changing: stale after the threshold (60 s minimum,
	// so the test backdates the file instead of waiting).
	out := filepath.Join(dir, "out.csv")
	os.WriteFile(out, []byte("x"), 0o600)
	if code := admin("POST", "/api/v1/alarm-rules", fmt.Sprintf(`{"machineId":%q,"metric":"fileAge","op":">","threshold":3600,"forSec":0,"severity":"warning","enabled":true,"target":%q}`, creds.AgentID, out), nil); code != 201 {
		t.Fatalf("file rule: %d", code)
	}
	waitFor(t, 10*time.Second, func() bool { m := machine(); return len(m.Files) == 1 && m.Files[0].Exists })
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(out, old, old)
	waitFor(t, 25*time.Second, func() bool { l := alarms(); return len(l) == 1 && l[0].Metric == "fileAge" })
	os.WriteFile(out, []byte("y"), 0o600)
	waitFor(t, 25*time.Second, func() bool { return len(alarms()) == 0 })
}
