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
	"sync/atomic"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/hub/server"
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// fakePlatform is a deterministic platform for tests.
type fakePlatform struct {
	samples atomic.Int64
	hw      string // hardware UUID; "" = TEST-HW-1
}

func (f *fakePlatform) Info(ctx context.Context) (platform.Info, error) {
	hw := f.hw
	if hw == "" {
		hw = "TEST-HW-1"
	}
	return platform.Info{OS: protocol.OSLinux, OSVersion: "Test OS 1", OSBuild: "1", Hostname: "test-host",
		BootTime: time.Now().Add(-time.Hour).Truncate(time.Second), HardwareUUID: hw, Serial: "S1"}, nil
}
func (f *fakePlatform) Sample(ctx context.Context) (platform.Sample, error) {
	f.samples.Add(1)
	u := "tester"
	return platform.Sample{UptimeSec: 3600, IdleSeconds: 5, ConsoleUser: &u, Load1: 0.5, MemoryPressure: "normal", DiskFreeBytes: 1 << 30}, nil
}
func (f *fakePlatform) WatchPower(ctx context.Context, emit func(string)) error {
	<-ctx.Done()
	return nil
}
func (f *fakePlatform) Collectors(platform.Options) []platform.Collector { return nil }

const adminToken = "integration-admin-token-0123456789"

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// hubClient trusts only the test hub's pinned key; hubFingerprint is that pin.
var (
	hubClient      = http.DefaultClient
	hubFingerprint string
)

// pinnedConfig is a default agent config that pins the test hub.
func pinnedConfig() agent.Config {
	c := agent.DefaultConfig()
	c.HubCertFingerprint = hubFingerprint
	return c
}

func startHub(t *testing.T, addr, db string) (stop func()) {
	// Create the hub identity first so the test knows the pin (the hub loads the same key).
	_, fp, err := tlspin.LoadOrCreate(filepath.Dir(db))
	if err != nil {
		t.Fatal(err)
	}
	hubFingerprint, hubClient = fp, tlspin.HTTPClient(fp, 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		cfg := config.Config{Listen: addr, DBPath: db, AdminToken: adminToken, UnresponsiveAfter: 45 * time.Second, OfflineAfter: 120 * time.Second, TLS: true}
		if err := server.Run(ctx, cfg); err != nil {
			t.Errorf("hub: %v", err)
		}
	}()
	waitFor(t, 10*time.Second, func() bool {
		resp, err := hubClient.Get("https://" + addr + "/healthz")
		if err == nil {
			resp.Body.Close()
		}
		return err == nil && resp.StatusCode == 200
	})
	return func() { cancel(); <-done }
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func adminGet(t *testing.T, addr, path string, out any) int {
	req, _ := http.NewRequest("GET", "https://"+addr+path, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := hubClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestAgentBuffersWhileHubIsDownAndBackfills(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	stopHub := startHub(t, addr, db)

	// Enrollment token via the admin API.
	var et protocol.EnrollmentTokenResponse
	{
		req, _ := http.NewRequest("POST", "https://"+addr+"/api/v1/enrollment-tokens", jsonBody(`{"uses":1,"expiresInHours":1}`))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := hubClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		json.NewDecoder(resp.Body).Decode(&et)
		resp.Body.Close()
	}

	fp := &fakePlatform{}
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	cfg := pinnedConfig()
	creds, err := agent.Enroll(context.Background(), paths, cfg, "https://"+addr, et.Token, nil, fp)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ = agent.LoadConfig(paths.ConfigFile)
	cfg.HeartbeatIntervalSec = 1 // below the validated minimum; fine for a test
	a, err := agent.New(cfg, paths, fp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	actx, stopAgent := context.WithCancel(context.Background())
	agentDone := make(chan struct{})
	go func() { a.Run(actx); close(agentDone) }()
	defer func() { stopAgent(); <-agentDone }()

	machine := func() protocol.MachineDetail {
		var d protocol.MachineDetail
		adminGet(t, addr, "/api/v1/machines/"+creds.AgentID, &d)
		return d
	}
	waitFor(t, 10*time.Second, func() bool {
		m := machine().Machine
		return m.Status == "online" && m.ConsoleUser != nil && m.OS != nil && *m.OS == "linux"
	})

	// Hub goes away; the agent keeps sampling into its buffer.
	stopHub()
	before := fp.samples.Load()
	waitFor(t, 15*time.Second, func() bool { return fp.samples.Load() >= before+4 })
	if n, _ := a.Buffer.Stats(); n < 3 {
		t.Fatalf("expected buffered records while hub is down, got %d", n)
	}

	// Hub returns: the agent reconnects, backfills, and the buffer drains.
	stopHub = startHub(t, addr, db)
	defer stopHub()
	waitFor(t, 30*time.Second, func() bool {
		n, _ := a.Buffer.Stats()
		return n <= 1 && machine().Machine.Status == "online"
	})

	var hist []protocol.StatusEvent
	adminGet(t, addr, fmt.Sprintf("/api/v1/machines/%s/status-history?since=2000-01-01T00:00:00Z", creds.AgentID), &hist)
	var sawHubOffline, sawBackfill bool
	for _, e := range hist {
		if e.To == "unknown" && e.Reason == "hubOffline" {
			sawHubOffline = true
			if e.From != "online" { // a clean hub stop must not record the machine as offline first
				t.Fatalf("hubOffline came from %q, want online: %+v", e.From, hist)
			}
		}
		sawBackfill = sawBackfill || (e.From == "unknown" && e.To == "online" && e.Reason == "backfill")
	}
	if !sawHubOffline || !sawBackfill {
		t.Fatalf("history missing hubOffline/backfill events: %+v", hist)
	}
}

func jsonBody(s string) io.Reader { return &stringReader{s: s} }

type stringReader struct {
	s string
	i int
}

func (r *stringReader) Read(p []byte) (int, error) {
	if r.i >= len(r.s) {
		return 0, io.EOF
	}
	n := copy(p, r.s[r.i:])
	r.i += n
	return n, nil
}
