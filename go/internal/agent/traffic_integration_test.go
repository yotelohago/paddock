package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// The real agent, on this machine's real counters, through the real hub:
// a watch starts 1-second samples that reach the admin event stream (with
// the open connections on a watched port), and heartbeats build history.
func TestLiveTrafficEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	defer startHub(t, addr, db)()

	admin := func(method, path, body string, out any) int {
		req, _ := http.NewRequest(method, "https://"+addr+path, strings.NewReader(body))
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
	fp := &fakePlatform{}
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	creds, err := agent.Enroll(context.Background(), paths, pinnedConfig(), "https://"+addr, et.Token, nil, fp)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	cfg.HeartbeatIntervalSec = 1
	a, err := agent.New(cfg, paths, fp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { stop(); <-done }()
	waitFor(t, 10*time.Second, func() bool {
		var d protocol.MachineDetail
		adminGet(t, addr, "/api/v1/machines/"+creds.AgentID, &d)
		return d.Machine.Status == "online"
	})

	// Something to watch: a local listener with two open connections.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}

	wctx, wcancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer wcancel()
	evs, _, err := websocket.Dial(wctx, "wss://"+addr+"/api/v1/events",
		&websocket.DialOptions{HTTPClient: hubClient, HTTPHeader: http.Header{"Authorization": {"Bearer " + adminToken}}})
	if err != nil {
		t.Fatal(err)
	}
	defer evs.CloseNow()
	var resp protocol.TrafficWatchResponse
	if code := admin("POST", "/api/v1/traffic/watch", fmt.Sprintf(`{"machineIds":["%s"],"ports":[%d]}`, creds.AgentID, port), &resp); code != 200 || len(resp.Watching) != 1 {
		t.Fatalf("watch: %d %+v", code, resp)
	}
	var got protocol.MachineTraffic
	samples := 0
	for {
		_, b, err := evs.Read(wctx)
		if err != nil {
			t.Fatalf("no traffic sample with the port's connections (%d samples, last %+v ports %+v): %v", samples, got.Sample, got.Sample.Ports, err)
		}
		var env protocol.Envelope
		json.Unmarshal(b, &env)
		if env.Type != protocol.TypeMachineTraffic {
			continue
		}
		samples++
		json.Unmarshal(env.Payload, &got)
		if got.MachineID != creds.AgentID {
			continue
		}
		if len(got.Sample.Ports) == 1 {
			if got.Sample.Ports[0].Port != port || got.Sample.Ports[0].Established < 2 {
				t.Fatalf("wrong count for the 2 open connections: %+v", got.Sample.Ports)
			}
			break
		}
		// macOS hides the TCP table from processes its privacy rules don't
		// allow (an unsigned test binary); the agent then leaves the count
		// out rather than reporting 0. The installed agent runs as root.
		if runtime.GOOS == "darwin" && samples >= 3 {
			t.Logf("this test process can't see TCP connections; per-port counts omitted, as they should be")
			break
		}
	}
	if got.Sample.CPUPercent == nil || got.Sample.MemUsedPercent == nil {
		t.Errorf("no CPU or memory in %+v", got.Sample)
	}

	// Heartbeats every second carry the interface counters: history appears.
	waitFor(t, 15*time.Second, func() bool {
		var h protocol.TrafficHistory
		adminGet(t, addr, "/api/v1/machines/"+creds.AgentID+"/traffic?hours=1", &h)
		return len(h.Points) > 0
	})
	// Stopping: no more samples once the agent hears it.
	admin("POST", "/api/v1/traffic/watch", `{"machineIds":[],"ports":[]}`, nil)
}
