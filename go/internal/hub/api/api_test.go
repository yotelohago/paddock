package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/yotelohago/paddock/go/internal/hub/alarms"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/agentws"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/backup"
	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/settings"
	"github.com/yotelohago/paddock/go/internal/hub/status"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

const (
	adminToken = "test-admin-token-123456"
	testHubID  = "hub_test0000000000000"
)

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	clock *clock.Fake
	eng   *status.Engine
	st    *store.SQLite
	cmds  *commands.Service
	api   *Server
}

func (h *harness) srvStore() *store.SQLite { return h.st }

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC))
	bus := events.NewBus()
	dups := &agentws.Duplicates{}
	vl := views.Loader{Store: st, Dups: dups, Now: clk.Now}
	eng := &status.Engine{Store: st, Clock: clk, Config: status.DefaultConfig()}
	cmds := &commands.Service{Store: st, Clock: clk, Bus: bus, HubID: testHubID}
	agents := &agentws.Handler{Store: st, Clock: clk, Engine: eng, Bus: bus, Views: vl, Commands: cmds, Dups: dups}
	cmds.Deliver = agents.Send
	var eng2 *status.Engine
	hs, err := settings.Open(t.TempDir(), protocol.DefaultHubSettings(), func(h protocol.HubSettings) {
		c := eng2.CurrentConfig()
		c.OfflineAfter = time.Duration(h.OfflineAfterSec) * time.Second
		eng2.SetConfig(context.Background(), c)
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st, Clock: clk, Admin: &auth.Tokens{Store: st, Static: auth.NewStaticAdmin(adminToken)}, Bus: bus, Engine: eng,
		Agents: agents, Views: vl, Commands: cmds, Settings: hs}
	s.Alarms = &alarms.Service{Store: st, Views: vl, Clock: clk, Bus: bus}
	backupDir := t.TempDir()
	os.WriteFile(filepath.Join(backupDir, "hub-tls.key"), []byte("TEST KEY"), 0o600)
	s.Backup = func(ctx context.Context, w io.Writer, h backup.Header, pass string) error {
		return backup.Write(w, backup.Source{DataDir: backupDir, Header: h, Snapshot: func(d string) error { return st.Snapshot(ctx, d) }}, pass)
	}
	eng2 = eng
	eng.OnTransition = s.OnTransition
	srv := httptest.NewServer(s.Routes())
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, clock: clk, eng: eng, st: st, cmds: cmds, api: s}
}

func (h *harness) do(method, path, token string, body any, out any) int {
	h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, &buf)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			h.t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func (h *harness) dial(path, token string) *websocket.Conn {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(h.srv.URL, "http")+path,
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	if err != nil {
		h.t.Fatalf("dial %s: %v", path, err)
	}
	return c
}

func send(t *testing.T, c *websocket.Conn, typ string, payload any) {
	t.Helper()
	env, _ := protocol.NewEnvelope(typ, time.Now(), payload)
	b, _ := json.Marshal(env)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

// nextEvent reads events until one of type typ arrives.
func nextEvent(t *testing.T, c *websocket.Conn, typ string, out any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for %s: %v", typ, err)
		}
		var env protocol.Envelope
		json.Unmarshal(b, &env)
		if env.Type == typ {
			if err := json.Unmarshal(env.Payload, out); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
}

// A newer agent sending fields this hub doesn't know must still enroll.
func TestEnrollIgnoresUnknownFields(t *testing.T) {
	h := newHarness(t)
	var et protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	body := map[string]any{"enrollmentToken": et.Token, "hardwareUUID": "HW-F", "hostname": "future", "someFutureField": map[string]int{"x": 1}}
	if code := h.do("POST", "/api/v1/enroll", "", body, nil); code != 201 {
		t.Fatalf("enroll with unknown field: %d", code)
	}
	// Admin endpoints stay strict.
	if code := h.do("POST", "/api/v1/enrollment-tokens", adminToken, map[string]any{"uses": 1, "expiresInHours": 1, "typo": true}, nil); code != 400 {
		t.Fatalf("strict admin decode: %d", code)
	}
}

func TestAdminAuthRequired(t *testing.T) {
	h := newHarness(t)
	if code := h.do("GET", "/api/v1/machines", "", nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code := h.do("GET", "/api/v1/machines", "nope", nil, nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	if code := h.do("GET", "/healthz", "", nil, nil); code != 200 {
		t.Fatalf("healthz: %d", code)
	}
}

func TestEnrollConnectHeartbeatDisconnect(t *testing.T) {
	h := newHarness(t)
	var et protocol.EnrollmentTokenResponse
	if code := h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et); code != 201 {
		t.Fatalf("create token: %d", code)
	}
	evs := h.dial("/api/v1/events", adminToken)
	defer evs.CloseNow()

	var enr protocol.EnrollResponse
	req := protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: "HW-1", Serial: "S1", Hostname: "mini-01"}
	if code := h.do("POST", "/api/v1/enroll", "", req, &enr); code != 201 {
		t.Fatalf("enroll: %d", code)
	}
	if code := h.do("POST", "/api/v1/enroll", "", req, nil); code != 401 {
		t.Fatalf("token reuse should fail: %d", code)
	}

	var list []protocol.Machine
	h.do("GET", "/api/v1/machines", adminToken, nil, &list)
	if len(list) != 1 || list[0].Status != "neverSeen" || list[0].Activity != "unknown" {
		t.Fatalf("after enroll: %+v", list)
	}

	// Bad agent token is rejected.
	if _, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(h.srv.URL, "http")+"/agent/v1/connect",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer at_x.y"}}}); err == nil {
		t.Fatal("bad agent token accepted")
	}

	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	var st protocol.MachineStatusEvent
	nextEvent(t, evs, protocol.TypeMachineStatus, &st)
	if st.To != "online" || st.Reason != status.ReasonConnected {
		t.Fatalf("connect event: %+v", st)
	}

	user := "alex"
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.1.0", Hostname: "mini-01", OSVersion: "26.1", OSBuild: "25B78", BootTime: h.clock.Now().Add(-time.Hour)})
	send(t, agent, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: 1, UptimeSec: 3600, IdleSeconds: 400, ConsoleUser: &user, Load1: 0.5, MemoryPressure: "normal", DiskFreeBytes: 1 << 30})
	var hb protocol.MachineHeartbeatEvent
	for hb.Machine.IdleSeconds == nil {
		nextEvent(t, evs, protocol.TypeMachineHeartbeat, &hb)
	}
	if hb.Machine.Activity != "idle" || *hb.Machine.ConsoleUser != "alex" || *hb.Machine.OSVersion != "26.1" {
		t.Fatalf("heartbeat view: %+v", hb.Machine)
	}

	// Late heartbeat -> unresponsive on next sweep.
	h.clock.Advance(50 * time.Second)
	h.eng.Sweep(context.Background())
	nextEvent(t, evs, protocol.TypeMachineStatus, &st)
	if st.To != "unresponsive" {
		t.Fatalf("expected unresponsive: %+v", st)
	}

	// Sleep.
	send(t, agent, protocol.TypePower, protocol.Power{Seq: 2, Event: "willSleep"})
	nextEvent(t, evs, protocol.TypeMachineStatus, &st)
	if st.To != "sleeping" {
		t.Fatalf("expected sleeping: %+v", st)
	}

	agent.Close(websocket.StatusNormalClosure, "")
	// Still sleeping after the socket closes.
	time.Sleep(100 * time.Millisecond)
	var detail protocol.MachineDetail
	h.do("GET", "/api/v1/machines/"+enr.AgentID, adminToken, nil, &detail)
	if detail.Machine.Status != "sleeping" || detail.Machine.DisconnectedAt == nil || detail.Inventory != nil {
		t.Fatalf("detail after close: %+v", detail.Machine)
	}

	var hist []protocol.StatusEvent
	h.do("GET", "/api/v1/machines/"+enr.AgentID+"/status-history?since=2026-01-01T00:00:00Z", adminToken, nil, &hist)
	if len(hist) != 3 {
		t.Fatalf("history: %+v", hist)
	}

	// PATCH + DELETE.
	var m protocol.Machine
	if code := h.do("PATCH", "/api/v1/machines/"+enr.AgentID, adminToken, map[string]any{"displayName": "Mini One", "tags": []string{"lab", "lab", " ci "}}, &m); code != 200 {
		t.Fatalf("patch: %d", code)
	}
	if m.DisplayName != "Mini One" || len(m.Tags) != 2 || m.Tags[1] != "ci" {
		t.Fatalf("patched: %+v", m)
	}
	if code := h.do("DELETE", "/api/v1/machines/"+enr.AgentID, adminToken, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	var rm protocol.MachineRemovedEvent
	nextEvent(t, evs, protocol.TypeMachineRemoved, &rm)
	if c, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(h.srv.URL, "http")+"/agent/v1/connect",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + enr.AgentToken}}}); err == nil {
		c.CloseNow()
		t.Fatal("revoked agent token accepted")
	}
}

func TestInventoryAndHeartbeatDedupe(t *testing.T) {
	h := newHarness(t)
	var et protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	var enr protocol.EnrollResponse
	h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: "HW-2", Hostname: "mini-02"}, &enr)
	evs := h.dial("/api/v1/events", adminToken)
	defer evs.CloseNow()
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()

	tr := true
	send(t, agent, protocol.TypeInventory, protocol.Inventory{
		AgentVersion: "0.1.0", CollectedAt: h.clock.Now(), Errors: map[string]string{},
		SoftwareUpdates:      []protocol.SoftwareUpdate{{Label: "a", Title: "A"}, {Label: "b", Title: "B"}},
		LimaVMs:              []protocol.LimaVM{{Name: "x", Status: "Running"}, {Name: "y", Status: "Stopped"}},
		Interfaces:           []protocol.Interface{{Name: "utun3", IPv4: []string{"100.64.1.2"}, IsTailscale: true}, {Name: "en0", IPv4: []string{"192.168.1.20"}}},
		ScreenSharingEnabled: &tr,
	})
	var inv protocol.MachineInventoryEvent
	nextEvent(t, evs, protocol.TypeMachineInventory, &inv)

	var list []protocol.Machine
	h.do("GET", "/api/v1/machines", adminToken, nil, &list)
	s := list[0].Summary
	if s.PendingUpdates != 2 || s.LimaRunning != 1 || s.LimaTotal != 2 || *s.PrimaryIPv4 != "192.168.1.20" || !*s.ScreenSharingEnabled {
		t.Fatalf("summary: %+v", s)
	}

	// seq 5 then a stale seq 3: the stale one must be ignored.
	u1, u2 := "first", "stale"
	send(t, agent, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: 5, ConsoleUser: &u1, MemoryPressure: "normal"})
	send(t, agent, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: 3, ConsoleUser: &u2, MemoryPressure: "normal"})
	send(t, agent, protocol.TypePower, protocol.Power{Event: "didWake"}) // a marker we can wait for
	time.Sleep(200 * time.Millisecond)
	var d protocol.MachineDetail
	h.do("GET", "/api/v1/machines/"+enr.AgentID, adminToken, nil, &d)
	if d.Machine.ConsoleUser == nil || *d.Machine.ConsoleUser != "first" {
		t.Fatalf("stale heartbeat applied: %v", d.Machine.ConsoleUser)
	}
	if d.Inventory == nil || len(d.Inventory.LimaVMs) != 2 {
		t.Fatalf("detail inventory: %+v", d.Inventory)
	}
}

// TestReconnectRaceStaysOnline reproduces wake-from-sleep: the agent drops its old
// socket and reconnects within the same millisecond (the fake clock never moves).
func TestDuplicateAgentFlagged(t *testing.T) {
	h := newHarness(t)
	var et protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	var enr protocol.EnrollResponse
	h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: "HW-D", Hostname: "clone"}, &enr)
	machine := func() protocol.Machine {
		var d protocol.MachineDetail
		h.do("GET", "/api/v1/machines/"+enr.AgentID, adminToken, nil, &d)
		return d.Machine
	}
	ctx := context.Background()
	prev := h.dial("/agent/v1/connect", enr.AgentToken)
	for i := 0; i < 6; i++ {
		send(t, prev, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: int64(i + 1)})
		time.Sleep(20 * time.Millisecond)
		next := h.dial("/agent/v1/connect", enr.AgentToken)
		// The replaced agent is told why, so it can back off.
		var err error
		for err == nil {
			_, _, err = prev.Read(ctx)
		}
		var ce websocket.CloseError
		if !errors.As(err, &ce) || ce.Code != websocket.StatusGoingAway || ce.Reason != protocol.CloseReasonReplaced {
			t.Fatalf("replaced agent got %v", err)
		}
		prev = next
		h.clock.Advance(30 * time.Second)
	}
	m := machine()
	if m.DuplicateAgentSince == nil {
		t.Fatal("duplicateAgentSince not set")
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	found := false
	for _, a := range audit {
		found = found || a.Action == "machine.duplicateAgent"
	}
	if !found {
		t.Fatal("no machine.duplicateAgent audit entry")
	}
	// Calm for a whole window: cleared.
	h.clock.Advance(11 * time.Minute)
	if m := machine(); m.DuplicateAgentSince != nil {
		t.Fatal("still flagged after a quiet window")
	}
	prev.CloseNow()
}

func TestReconnectRaceStaysOnline(t *testing.T) {
	h := newHarness(t)
	var et protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	var enr protocol.EnrollResponse
	h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: "HW-R", Hostname: "mini-r"}, &enr)
	status := func() protocol.Machine {
		var d protocol.MachineDetail
		h.do("GET", "/api/v1/machines/"+enr.AgentID, adminToken, nil, &d)
		return d.Machine
	}
	waitStatus := func(want string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if status().Status == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("status = %s, want %s", status().Status, want)
	}

	a1 := h.dial("/agent/v1/connect", enr.AgentToken)
	waitStatus("online")
	send(t, a1, protocol.TypePower, protocol.Power{Seq: 1, Event: protocol.PowerWillSleep})
	waitStatus("sleeping")

	for i := 0; i < 20; i++ {
		// Order 1: old socket closes first, then the new one connects.
		a1.Close(websocket.StatusNormalClosure, "")
		a2 := h.dial("/agent/v1/connect", enr.AgentToken)
		waitStatus("online")
		time.Sleep(30 * time.Millisecond) // let any late cleanup of a1 run
		if m := status(); m.Status != "online" {
			t.Fatalf("iteration %d (close then connect): %s", i, m.Status)
		}
		// Order 2: new socket connects while the old one is still open.
		a3 := h.dial("/agent/v1/connect", enr.AgentToken)
		a2.CloseNow()
		time.Sleep(30 * time.Millisecond)
		if m := status(); m.Status != "online" {
			t.Fatalf("iteration %d (connect then close): %s", i, m.Status)
		}
		a1 = a3
	}
	a1.CloseNow()
}

type fakeTailnet struct {
	st      protocol.TailscaleStatus
	signOut bool
}

func (f *fakeTailnet) Status() protocol.TailscaleStatus { return f.st }
func (f *fakeTailnet) Enable(context.Context) error {
	f.st = protocol.TailscaleStatus{Enabled: true, State: "needsLogin", LoginURL: "https://login.tailscale.com/a/x"}
	return nil
}
func (f *fakeTailnet) Disable(_ context.Context, signOut bool) error {
	f.st, f.signOut = protocol.TailscaleStatus{State: "off"}, signOut
	return nil
}

// Whoever opens the Tailscale login URL first adds the hub to their
// tailnet: only devices that manage the hub see it.
func TestTailscaleLoginURLOnlyForManageHub(t *testing.T) {
	h := newHarness(t)
	h.api.Tailnet = &fakeTailnet{st: protocol.TailscaleStatus{Enabled: true, State: "needsLogin", LoginURL: "https://login.tailscale.com/a/x"}}
	owner, viewer := newSigner(t), newSigner(t)
	prOwner, prViewer := h.pair(t, owner, "Alex's Mac"), h.pair(t, viewer, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleViewer})
	var st protocol.TailscaleStatus
	if code := h.do("GET", "/api/v1/tailscale", prViewer.AdminToken, nil, &st); code != 200 || st.LoginURL != "" || st.State != "needsLogin" {
		t.Fatalf("viewer: %d %+v", code, st)
	}
	if code := h.do("GET", "/api/v1/tailscale", prOwner.AdminToken, nil, &st); code != 200 || st.LoginURL == "" {
		t.Fatalf("owner: %d %+v", code, st)
	}
}

func TestTailscaleEndpoints(t *testing.T) {
	h := newHarness(t)
	var st protocol.TailscaleStatus
	if code := h.do("GET", "/api/v1/tailscale", adminToken, nil, &st); code != 200 || st.State != "off" {
		t.Fatalf("without a node: %d %+v", code, st)
	}
	if code := h.do("POST", "/api/v1/tailscale/enable", adminToken, nil, &st); code != 501 {
		t.Fatalf("enable without a node: %d", code)
	}
	fake := &fakeTailnet{st: protocol.TailscaleStatus{State: "off"}}
	h.api.Tailnet = fake
	if code := h.do("GET", "/api/v1/tailscale", "", nil, nil); code != 401 {
		t.Fatalf("unauthenticated: %d", code)
	}
	if code := h.do("POST", "/api/v1/tailscale/enable", adminToken, nil, &st); code != 200 || st.State != "needsLogin" || st.LoginURL == "" {
		t.Fatalf("enable: %d %+v", code, st)
	}
	if code := h.do("POST", "/api/v1/tailscale/disable", adminToken, protocol.TailscaleDisableRequest{SignOut: true}, &st); code != 200 || st.State != "off" || !fake.signOut {
		t.Fatalf("disable: %d %+v signOut=%v", code, st, fake.signOut)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit?limit=5", adminToken, nil, &audit)
	got := []string{}
	for _, e := range audit {
		got = append(got, e.Action)
	}
	if strings.Join(got, ",") != "tailscale.signOut,tailscale.enable" {
		t.Fatalf("audit: %v", got)
	}
}

// backupRequest is what an owner's app sends: the passphrase and a signed,
// single-use request bound to it.
func (h *harness) backupRequest(t *testing.T, signer *testSigner, pass string, mutate func(*protocol.BackupPayload)) protocol.BackupRequest {
	now := h.clock.Now()
	p := protocol.BackupPayload{T: protocol.BackupPayloadType, HubID: testHubID, RequestID: protocol.NewULID(now), IssuedAt: now,
		ExpiresAt: now.Add(5 * time.Minute), PassphraseSHA256: protocol.BackupPassphraseDigest(testHubID, pass)}
	if mutate != nil {
		mutate(&p)
	}
	signed := signer.sign(t, p)
	return protocol.BackupRequest{Passphrase: pass, Request: &signed}
}

func (h *harness) postBackup(t *testing.T, token string, body any) (int, []byte, http.Header) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/v1/hub/backup", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, resp.Header
}

func TestHubBackupExport(t *testing.T) {
	h := newHarness(t)
	var et protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	var enr protocol.EnrollResponse
	h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: "HW-B", Hostname: "backed-up"}, &enr)
	owner := newSigner(t)
	pr := h.pair(t, owner, "Alex's Mac")
	const pass = "long enough pass"

	if code, _, _ := h.postBackup(t, pr.AdminToken, h.backupRequest(t, owner, "short", nil)); code != http.StatusBadRequest {
		t.Fatalf("short passphrase: %d", code)
	}
	if code := h.do("POST", "/api/v1/hub/backup", "", map[string]string{"passphrase": pass}, nil); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	code, data, hdr := h.postBackup(t, pr.AdminToken, h.backupRequest(t, owner, pass, nil))
	if code != 200 || !strings.Contains(hdr.Get("Content-Disposition"), ".paddockbackup") {
		t.Fatalf("export: %d %v", code, hdr)
	}
	hd, err := backup.ReadHeader(bytes.NewReader(data))
	if err != nil || hd.Machines != 1 || hd.HubID != testHubID {
		t.Fatalf("header %+v %v", hd, err)
	}
	dst := t.TempDir()
	if _, err := backup.Restore(bytes.NewReader(data), pass, dst, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(context.Background(), filepath.Join(dst, backup.DBFile))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ms, _ := st.ListMachines(context.Background())
	if len(ms) != 1 || ms[0].Hostname != "backed-up" {
		t.Fatalf("restored machines %+v", ms)
	}
	if k, _ := os.ReadFile(filepath.Join(dst, "hub-tls.key")); string(k) != "TEST KEY" {
		t.Fatal("hub key not restored")
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	if len(audit) == 0 || audit[0].Action != "hub.backup" {
		t.Fatalf("audit %+v", audit)
	}
}

// A backup holds the hub's key and every third-party secret: an admin
// token alone (even an owner's) doesn't get one. It takes an owner's
// device and a fresh request signed by that device's own key, for this
// passphrase; the static token can't sign (the CLI backs up locally).
func TestHubBackupNeedsAnOwnersSignedRequest(t *testing.T) {
	h := newHarness(t)
	owner, adm, pending := newSigner(t), newSigner(t), newSigner(t)
	prOwner, prAdm, prPending := h.pair(t, owner, "Alex's Mac"), h.pair(t, adm, "Alex's iPhone"), h.pair(t, pending, "Someone's laptop")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{adm, protocol.RoleAdmin})
	const pass = "long enough pass"
	for name, tc := range map[string]struct {
		token string
		body  any
		want  int
	}{
		"no signed request":        {prOwner.AdminToken, map[string]string{"passphrase": pass}, http.StatusBadRequest},
		"the static token":         {adminToken, map[string]string{"passphrase": pass}, http.StatusForbidden},
		"a pending device":         {prPending.AdminToken, h.backupRequest(t, pending, pass, nil), http.StatusForbidden},
		"an admin (not an owner)":  {prAdm.AdminToken, h.backupRequest(t, adm, pass, nil), http.StatusForbidden},
		"signed by another device": {prAdm.AdminToken, h.backupRequest(t, owner, pass, nil), http.StatusForbidden},
		"another passphrase":       {prOwner.AdminToken, protocol.BackupRequest{Passphrase: "another long passphrase", Request: h.backupRequest(t, owner, pass, nil).Request}, http.StatusBadRequest},
		"another hub":              {prOwner.AdminToken, h.backupRequest(t, owner, pass, func(p *protocol.BackupPayload) { p.HubID = "hub_other" }), http.StatusBadRequest},
		"expired": {prOwner.AdminToken, h.backupRequest(t, owner, pass, func(p *protocol.BackupPayload) {
			p.IssuedAt, p.ExpiresAt = p.IssuedAt.Add(-time.Hour), p.IssuedAt.Add(-50*time.Minute)
		}), http.StatusBadRequest},
		"valid for too long":   {prOwner.AdminToken, h.backupRequest(t, owner, pass, func(p *protocol.BackupPayload) { p.ExpiresAt = p.IssuedAt.Add(time.Hour) }), http.StatusBadRequest},
		"not a backup request": {prOwner.AdminToken, h.backupRequest(t, owner, pass, func(p *protocol.BackupPayload) { p.T = protocol.CancelPayloadType }), http.StatusBadRequest},
	} {
		if code, _, _ := h.postBackup(t, tc.token, tc.body); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}
	// A signed request is single use.
	req := h.backupRequest(t, owner, pass, nil)
	if code, _, _ := h.postBackup(t, prOwner.AdminToken, req); code != 200 {
		t.Fatalf("owner: %d", code)
	}
	if code, _, _ := h.postBackup(t, prOwner.AdminToken, req); code != http.StatusConflict {
		t.Fatalf("replayed: %d", code)
	}
}

func TestTailscaleOfflineMode(t *testing.T) {
	h := newHarness(t)
	h.api.Offline = true
	var st protocol.TailscaleStatus
	if code := h.do("GET", "/api/v1/tailscale", adminToken, nil, &st); code != 200 || st.State != "off" || !strings.Contains(st.Error, "offline mode") {
		t.Fatalf("status: %d %+v", code, st)
	}
	if code := h.do("POST", "/api/v1/tailscale/enable", adminToken, nil, nil); code != 403 {
		t.Fatalf("enable in offline mode: %d", code)
	}
}
