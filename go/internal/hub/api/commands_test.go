package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// testSigner stands in for the admin app's Secure Enclave key.
type testSigner struct {
	key   *ecdsa.PrivateKey
	pub   string
	keyID string
}

func newSigner(t *testing.T) *testSigner {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
	return &testSigner{key: k, pub: base64.StdEncoding.EncodeToString(raw), keyID: signing.KeyID(raw)}
}

func (s *testSigner) sign(t *testing.T, payload any) protocol.Signed {
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Signed{Payload: base64.StdEncoding.EncodeToString(raw), KeyID: s.keyID, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func (h *harness) pairingCode(t *testing.T) string {
	code, rec := auth.NewPairingCode("")
	rec.CreatedAt = h.clock.Now()
	st := h.srvStore()
	if err := st.CreatePairingCode(context.Background(), rec, h.clock.Now().Add(15*time.Minute), ""); err != nil {
		t.Fatal(err)
	}
	return code
}

func enrollMachine(t *testing.T, h *harness, hw string) protocol.EnrollResponse {
	var et protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	var enr protocol.EnrollResponse
	if code := h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: hw, Hostname: hw}, &enr); code != 201 {
		t.Fatalf("enroll %d", code)
	}
	return enr
}

func readUntil(t *testing.T, c *websocket.Conn, typ string, out any) {
	t.Helper()
	nextEvent(t, c, typ, out)
}

func TestPairAndSignedCommands(t *testing.T) {
	h := newHarness(t)
	signer := newSigner(t)

	// Pairing: bad code fails, good code works once, first key is approved.
	if code := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: "AAAA-AAAA", AdminPublicKey: signer.pub, DeviceName: "Test Mac"}, nil); code != 401 {
		t.Fatalf("bad code: %d", code)
	}
	code := h.pairingCode(t)
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: signer.pub, DeviceName: "Test Mac"}, &pr); c != 201 {
		t.Fatalf("pair: %d", c)
	}
	if !pr.Approved || pr.AdminKeyID != signer.keyID || pr.HubID != testHubID {
		t.Fatalf("pair response %+v", pr)
	}
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: signer.pub, DeviceName: "Test Mac"}, nil); c != 401 {
		t.Fatalf("code reuse: %d", c)
	}
	// The paired token works for the admin API.
	if c := h.do("GET", "/api/v1/machines", pr.AdminToken, nil, nil); c != 200 {
		t.Fatalf("admin token: %d", c)
	}

	online := enrollMachine(t, h, "HW-ON")
	offline := enrollMachine(t, h, "HW-OFF")
	if len(online.AdminKeys) != 1 || online.AdminKeys[0].KeyID != signer.keyID || online.HubID != testHubID {
		t.Fatalf("enroll response keys: %+v", online)
	}
	agent := h.dial("/agent/v1/connect", online.AgentToken)
	defer agent.CloseNow()
	time.Sleep(50 * time.Millisecond)
	evs := h.dial("/api/v1/events", pr.AdminToken)
	defer evs.CloseNow()

	now := h.clock.Now()
	payload := protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B1", HubID: testHubID,
		Targets: []protocol.Target{{MachineID: online.AgentID, CommandID: "C-ON"}, {MachineID: offline.AgentID, CommandID: "C-OFF"}},
		Kind:    "shell", Args: json.RawMessage(`{"script":"sw_vers"}`), RunAs: "root", TimeoutSec: 60, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	batch := signer.sign(t, payload)

	// Rejections: unsigned/tampered, wrong hub, unknown key.
	tampered := batch
	tampered.Signature = signer.sign(t, map[string]string{"x": "y"}).Signature
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: tampered}, nil); c != 403 {
		t.Fatalf("tampered batch: %d", c)
	}
	other := payload
	other.HubID = "hub_other"
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: signer.sign(t, other)}, nil); c != 400 {
		t.Fatalf("wrong hub: %d", c)
	}
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: newSigner(t).sign(t, payload)}, nil); c != 403 {
		t.Fatalf("unknown key: %d", c)
	}

	var resp protocol.CommandsResponse
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch}, &resp); c != 201 {
		t.Fatalf("create: %d", c)
	}
	status := map[string]string{}
	for _, c := range resp.Commands {
		status[c.MachineID] = c.Status
	}
	if status[online.AgentID] != "sent" || status[offline.AgentID] != "failed" {
		t.Fatalf("statuses %v", status)
	}
	// Replay of the same batch is refused.
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch}, nil); c != 409 {
		t.Fatalf("replay: %d", c)
	}

	// The agent receives exactly its command with the original signed batch.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got protocol.Command
	for got.CommandID == "" {
		_, b, err := agent.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var env protocol.Envelope
		json.Unmarshal(b, &env)
		if env.Type == protocol.TypeCommand {
			json.Unmarshal(env.Payload, &got)
		}
	}
	if got.CommandID != "C-ON" || got.Batch != batch {
		t.Fatalf("agent got %+v", got)
	}

	// Agent reports; the hub records and publishes.
	send(t, agent, protocol.TypeCommandAccepted, protocol.CommandAccepted{CommandID: "C-ON", StartedAt: now})
	send(t, agent, protocol.TypeCommandOutput, protocol.CommandOutput{CommandID: "C-ON", Stream: "stdout", Seq: 0, Chunk: "ProductName: macOS\n"})
	code0 := int64(0)
	send(t, agent, protocol.TypeCommandResult, protocol.CommandResult{CommandID: "C-ON", ExitCode: &code0, DurationMs: 42, Status: "succeeded"})
	// An agent can't report on another machine's command.
	send(t, agent, protocol.TypeCommandResult, protocol.CommandResult{CommandID: "C-OFF", Status: "succeeded"})

	var out protocol.CommandOutputEvent
	readUntil(t, evs, protocol.TypeCommandOutputEv, &out)
	var res protocol.CommandResultEvent
	for res.Command.Status != "succeeded" {
		readUntil(t, evs, protocol.TypeCommandResultEv, &res)
	}
	var detail protocol.CommandDetail
	h.do("GET", "/api/v1/commands/C-ON", pr.AdminToken, nil, &detail)
	if detail.Stdout != "ProductName: macOS\n" || *detail.Command.ExitCode != 0 || detail.Command.Actor != "Test Mac ("+signer.keyID[:8]+")" {
		t.Fatalf("detail %+v", detail)
	}
	var off protocol.CommandDetail
	h.do("GET", "/api/v1/commands/C-OFF", pr.AdminToken, nil, &off)
	if off.Command.Status != "failed" || *off.Command.Error != "machineOffline" {
		t.Fatalf("foreign result changed C-OFF: %+v", off.Command)
	}

	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", pr.AdminToken, nil, &audit)
	if len(audit) < 2 || audit[0].Action != "commands.create" || len(audit[0].Targets) != 2 {
		t.Fatalf("audit %+v", audit)
	}
}

func TestQueueIfOfflineDeliversOnConnect(t *testing.T) {
	h := newHarness(t)
	signer := newSigner(t)
	var pr protocol.PairResponse
	h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: signer.pub, DeviceName: "Mac"}, &pr)
	m := enrollMachine(t, h, "HW-Q")
	now := h.clock.Now()
	batch := signer.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "BQ", HubID: testHubID,
		Targets: []protocol.Target{{MachineID: m.AgentID, CommandID: "CQ"}}, Kind: "refreshInventory", Args: json.RawMessage(`{}`),
		RunAs: "root", TimeoutSec: 60, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
	var resp protocol.CommandsResponse
	h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch, QueueIfOffline: true}, &resp)
	if resp.Commands[0].Status != "queued" {
		t.Fatalf("status %s", resp.Commands[0].Status)
	}
	// Connecting + hello delivers it.
	agent := h.dial("/agent/v1/connect", m.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var welcome protocol.Welcome
	var cmd protocol.Command
	for cmd.CommandID == "" {
		_, b, err := agent.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var env protocol.Envelope
		json.Unmarshal(b, &env)
		switch env.Type {
		case protocol.TypeWelcome:
			json.Unmarshal(env.Payload, &welcome)
		case protocol.TypeCommand:
			json.Unmarshal(env.Payload, &cmd)
		}
	}
	if welcome.HubID != testHubID || len(welcome.AdminKeys) != 1 || cmd.CommandID != "CQ" {
		t.Fatalf("welcome %+v cmd %+v", welcome, cmd)
	}
	// Expiry: a queued command past its window becomes expired.
	m2 := enrollMachine(t, h, "HW-Q2")
	batch2 := signer.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "BQ2", HubID: testHubID,
		Targets: []protocol.Target{{MachineID: m2.AgentID, CommandID: "CQ2"}}, Kind: "refreshInventory", Args: json.RawMessage(`{}`),
		RunAs: "root", TimeoutSec: 60, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch2, QueueIfOffline: true}, nil)
	h.clock.Advance(2 * time.Minute)
	h.cmds.Expire(context.Background())
	var d protocol.CommandDetail
	h.do("GET", "/api/v1/commands/CQ2", pr.AdminToken, nil, &d)
	if d.Command.Status != "expired" {
		t.Fatalf("expired status %s", d.Command.Status)
	}
}

func TestSettingsAPI(t *testing.T) {
	h := newHarness(t)
	var hs protocol.HubSettings
	h.do("GET", "/api/v1/settings", adminToken, nil, &hs)
	// The name is always sent ("" without one), so apps can tell this hub keeps one.
	unnamed := hs
	unnamed.Name = nil
	if hs.Name == nil || *hs.Name != "" || unnamed != protocol.DefaultHubSettings() {
		t.Fatalf("defaults %+v", hs)
	}
	hs.OfflineAfterSec = 300
	if c := h.do("PUT", "/api/v1/settings", adminToken, hs, &hs); c != 200 || hs.OfflineAfterSec != 300 {
		t.Fatalf("put %d %+v", c, hs)
	}
	if h.eng.CurrentConfig().OfflineAfter != 300*time.Second {
		t.Fatal("engine not updated")
	}
	hs.OfflineAfterSec = 10
	if c := h.do("PUT", "/api/v1/settings", adminToken, hs, nil); c != 400 {
		t.Fatalf("invalid settings accepted: %d", c)
	}
}

var _ store.Store = (*store.SQLite)(nil)

func TestUpdateAgentCommand(t *testing.T) {
	h := newHarness(t)
	signer := newSigner(t)
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: signer.pub, DeviceName: "Test Mac"}, &pr); c != 201 {
		t.Fatalf("pair: %d", c)
	}
	m := enrollMachine(t, h, "HW-UPD")
	agent := h.dial("/agent/v1/connect", m.AgentToken)
	defer agent.CloseNow()
	time.Sleep(50 * time.Millisecond)

	const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	batch := func(id string, args protocol.UpdateAgentArgs) protocol.Signed {
		raw, _ := json.Marshal(args)
		now := h.clock.Now()
		return signer.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: testHubID,
			Targets: []protocol.Target{{MachineID: m.AgentID, CommandID: id}}, Kind: protocol.KindUpdateAgent, Args: raw,
			RunAs: "root", TimeoutSec: 900, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)})
	}
	good := protocol.UpdateAgentArgs{Version: "v0.5.0", Artifact: "paddock_0.5.0_arm64.deb", SHA256: sha,
		URL: protocol.ReleaseDownloadPrefix + "v0.5.0/paddock_0.5.0_arm64.deb"}
	bad := good
	bad.URL = "https://example.com/paddock_0.5.0_arm64.deb"
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch("C-BAD", bad)}, nil); c != 400 {
		t.Fatalf("bad URL: %d", c)
	}
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch("C-UPD", good)}, nil); c != 201 {
		t.Fatalf("create: %d", c)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", pr.AdminToken, nil, &audit)
	if len(audit) == 0 || audit[0].Kind == nil || *audit[0].Kind != protocol.KindUpdateAgent || audit[0].Summary == nil ||
		!strings.Contains(*audit[0].Summary, "update agent to v0.5.0 (paddock_0.5.0_arm64.deb)") {
		t.Fatalf("audit %+v", audit[0])
	}
}
