package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

type stubPlatform struct{ consoleUser *string }

func (s stubPlatform) Info(context.Context) (platform.Info, error) {
	return platform.Info{OS: "linux", Hostname: "t", HardwareUUID: "HW"}, nil
}
func (s stubPlatform) Sample(context.Context) (platform.Sample, error) {
	return platform.Sample{ConsoleUser: s.consoleUser, MemoryPressure: "normal"}, nil
}
func (stubPlatform) WatchPower(ctx context.Context, emit func(string)) error {
	<-ctx.Done()
	return nil
}
func (stubPlatform) Collectors(platform.Options) []platform.Collector { return nil }

type signer struct {
	key   *ecdsa.PrivateKey
	admin protocol.AdminKey
}

func newSigner() *signer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
	return &signer{key: k, admin: protocol.AdminKey{KeyID: signing.KeyID(raw), PublicKey: base64.StdEncoding.EncodeToString(raw)}}
}

func (s *signer) sign(payload any) protocol.Signed {
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	sig, _ := ecdsa.SignASN1(rand.Reader, s.key, sum[:])
	return protocol.Signed{Payload: base64.StdEncoding.EncodeToString(raw), KeyID: s.admin.KeyID, Signature: base64.StdEncoding.EncodeToString(sig)}
}

type power struct {
	mu      sync.Mutex
	actions []string
	restart int
}

func testAgent(t *testing.T, s *signer, consoleUser *string) (*Agent, *power) {
	t.Helper()
	dir := t.TempDir()
	paths := DefaultPaths(dir)
	cfg := DefaultConfig()
	cfg.HubURL = "http://hub.test"
	if err := SaveConfig(paths.ConfigFile, cfg); err != nil {
		t.Fatal(err)
	}
	SaveCredentials(paths, Credentials{AgentID: "M1", AgentToken: "at_x.y"})
	SaveTrust(paths, Trust{HubID: "hub_1", AdminKeys: []protocol.AdminKey{s.admin}})
	a, err := New(cfg, paths, stubPlatform{consoleUser}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	p := &power{}
	a.Hooks = Hooks{
		PowerAction: func(ctx context.Context, action string) error {
			p.mu.Lock()
			p.actions = append(p.actions, action)
			p.mu.Unlock()
			return nil
		},
		Restart: func() { p.mu.Lock(); p.restart++; p.mu.Unlock() },
	}
	t.Cleanup(func() { a.Buffer.Close() })
	return a, p
}

func batch(id, kind string, args any, runAs string, timeout int) protocol.BatchPayload {
	raw, _ := json.Marshal(args)
	now := time.Now().UTC()
	return protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B" + id, HubID: "hub_1",
		Targets: []protocol.Target{{MachineID: "M1", CommandID: id}}, Kind: kind, Args: raw, RunAs: runAs,
		TimeoutSec: timeout, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
}

// outbox helpers: with no connection, every command message lands in the outbox.
func (a *Agent) messages(typ, id string) []any {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []any
	for _, m := range a.outbox {
		if m.typ != typ {
			continue
		}
		switch p := m.payload.(type) {
		case protocol.CommandResult:
			if p.CommandID == id {
				out = append(out, p)
			}
		case protocol.CommandOutput:
			if p.CommandID == id {
				out = append(out, p)
			}
		case protocol.CommandRejected:
			if p.CommandID == id {
				out = append(out, p)
			}
		case protocol.CommandAccepted:
			if p.CommandID == id {
				out = append(out, p)
			}
		}
	}
	return out
}

func waitResult(t *testing.T, a *Agent, id string) protocol.CommandResult {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if r := a.messages(protocol.TypeCommandResult, id); len(r) > 0 {
			return r[0].(protocol.CommandResult)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no result for %s", id)
	return protocol.CommandResult{}
}

func output(a *Agent, id, stream string) string {
	var sb strings.Builder
	for _, m := range a.messages(protocol.TypeCommandOutput, id) {
		if o := m.(protocol.CommandOutput); o.Stream == stream {
			sb.WriteString(o.Chunk)
		}
	}
	return sb.String()
}

func me(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

func run(a *Agent, s *signer, p protocol.BatchPayload) {
	a.handleCommand(protocol.Command{CommandID: p.Targets[0].CommandID, Batch: s.sign(p)})
}

func TestVerificationRejections(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	cases := []struct {
		name   string
		cmd    func() protocol.Command
		reason string
	}{
		{"unknown key", func() protocol.Command {
			p := batch("c1", "refreshInventory", map[string]any{}, "root", 10)
			return protocol.Command{CommandID: "c1", Batch: newSigner().sign(p)}
		}, protocol.RejectUnknownKey},
		{"bad signature", func() protocol.Command {
			p := batch("c2", "refreshInventory", map[string]any{}, "root", 10)
			sg := s.sign(p)
			sg.Signature = s.sign(map[string]int{"x": 1}).Signature
			return protocol.Command{CommandID: "c2", Batch: sg}
		}, protocol.RejectBadSignature},
		{"wrong hub", func() protocol.Command {
			p := batch("c3", "refreshInventory", map[string]any{}, "root", 10)
			p.HubID = "hub_other"
			return protocol.Command{CommandID: "c3", Batch: s.sign(p)}
		}, protocol.RejectWrongHub},
		{"not targeted (other machine)", func() protocol.Command {
			p := batch("c4", "refreshInventory", map[string]any{}, "root", 10)
			p.Targets[0].MachineID = "M2"
			return protocol.Command{CommandID: "c4", Batch: s.sign(p)}
		}, protocol.RejectNotTargeted},
		{"not targeted (command id swapped)", func() protocol.Command {
			p := batch("c5", "refreshInventory", map[string]any{}, "root", 10)
			return protocol.Command{CommandID: "c5-other", Batch: s.sign(p)}
		}, protocol.RejectNotTargeted},
		{"expired", func() protocol.Command {
			p := batch("c6", "refreshInventory", map[string]any{}, "root", 10)
			p.IssuedAt, p.ExpiresAt = p.IssuedAt.Add(-time.Hour), p.IssuedAt.Add(-time.Minute)
			return protocol.Command{CommandID: "c6", Batch: s.sign(p)}
		}, protocol.RejectExpired},
		{"not yet valid", func() protocol.Command {
			p := batch("c7", "refreshInventory", map[string]any{}, "root", 10)
			p.IssuedAt, p.ExpiresAt = p.IssuedAt.Add(time.Hour), p.IssuedAt.Add(2*time.Hour)
			return protocol.Command{CommandID: "c7", Batch: s.sign(p)}
		}, protocol.RejectNotYetValid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.cmd()
			a.handleCommand(c)
			rj := a.messages(protocol.TypeCommandRejected, c.CommandID)
			if len(rj) != 1 || rj[0].(protocol.CommandRejected).Reason != tc.reason {
				t.Fatalf("got %+v, want %s", rj, tc.reason)
			}
		})
	}
	// Replay: the same signed command twice runs once.
	p := batch("r1", "refreshInventory", map[string]any{}, "root", 10)
	c := protocol.Command{CommandID: "r1", Batch: s.sign(p)}
	a.handleCommand(c)
	waitResult(t, a, "r1")
	a.handleCommand(c)
	if rj := a.messages(protocol.TypeCommandRejected, "r1"); len(rj) != 1 || rj[0].(protocol.CommandRejected).Reason != protocol.RejectReplay {
		t.Fatalf("replay: %+v", rj)
	}
	// The replay cache survives a restart.
	a2, _ := New(a.Config, a.Paths, stubPlatform{}, a.Log)
	a2.handleCommand(c)
	if rj := a2.messages(protocol.TypeCommandRejected, "r1"); len(rj) != 1 {
		t.Fatalf("replay after restart: %+v", rj)
	}
}

func TestShellRunner(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("sh1", "shell", map[string]string{"script": "echo out; echo err >&2; exit 3", "shell": "/bin/sh"}, me(t), 30))
	res := waitResult(t, a, "sh1")
	if res.Status != protocol.CmdFailed || res.ExitCode == nil || *res.ExitCode != 3 {
		t.Fatalf("%+v", res)
	}
	if output(a, "sh1", "stdout") != "out\n" || output(a, "sh1", "stderr") != "err\n" {
		t.Fatalf("output %q %q", output(a, "sh1", "stdout"), output(a, "sh1", "stderr"))
	}
	if len(a.messages(protocol.TypeCommandAccepted, "sh1")) != 1 {
		t.Fatal("no commandAccepted")
	}
	// The script is passed as a file, so shell metacharacters in it are just script text.
	run(a, s, batch("sh2", "shell", map[string]string{"script": "printf '%s\\n' \"$0\" | grep -c paddock-cmd-"}, me(t), 30))
	if r := waitResult(t, a, "sh2"); r.Status != protocol.CmdSucceeded || output(a, "sh2", "stdout") != "1\n" {
		t.Fatalf("script path: %+v %q", r, output(a, "sh2", "stdout"))
	}
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	marker := filepath.Join(t.TempDir(), "survived")
	start := time.Now()
	run(a, s, batch("to1", "shell", map[string]string{"script": "(sleep 3; touch " + marker + ") & sleep 30", "shell": "/bin/sh"}, me(t), 1))
	res := waitResult(t, a, "to1")
	if res.Status != protocol.CmdTimedOut || time.Since(start) > 8*time.Second {
		t.Fatalf("%+v after %s", res, time.Since(start))
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("background child survived the timeout: process group not killed")
	}
}

func TestCancel(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("cx", "shell", map[string]string{"script": "sleep 30", "shell": "/bin/sh"}, me(t), 60))
	for len(a.messages(protocol.TypeCommandAccepted, "cx")) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	now := time.Now().UTC()
	a.handleCancel(protocol.Cancel{CommandID: "cx", Cancel: s.sign(protocol.CancelPayload{T: protocol.CancelPayloadType, HubID: "hub_1", CommandID: "cx", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})})
	if r := waitResult(t, a, "cx"); r.Status != protocol.CmdCancelled {
		t.Fatalf("%+v", r)
	}
	// An unsigned/foreign cancel is ignored.
	run(a, s, batch("cy", "shell", map[string]string{"script": "sleep 1", "shell": "/bin/sh"}, me(t), 60))
	a.handleCancel(protocol.Cancel{CommandID: "cy", Cancel: newSigner().sign(protocol.CancelPayload{T: protocol.CancelPayloadType, HubID: "hub_1", CommandID: "cy", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})})
	if r := waitResult(t, a, "cy"); r.Status != protocol.CmdSucceeded {
		t.Fatalf("foreign cancel took effect: %+v", r)
	}
}

func TestOutputCapAndUTF8(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	old := MaxOutputPerStream
	MaxOutputPerStream = 100
	defer func() { MaxOutputPerStream = old }()
	run(a, s, batch("big", "shell", map[string]string{"script": "head -c 5000 /dev/zero | tr '\\000' a", "shell": "/bin/sh"}, me(t), 30))
	res := waitResult(t, a, "big")
	if !res.StdoutTruncated || len(output(a, "big", "stdout")) != 100 || res.Status != protocol.CmdSucceeded {
		t.Fatalf("%+v len=%d", res, len(output(a, "big", "stdout")))
	}
	MaxOutputPerStream = old
	// 2-byte characters across 32 KB chunk boundaries must arrive intact.
	run(a, s, batch("utf", "shell", map[string]string{"script": "i=0; while [ $i -lt 40000 ]; do printf 'é'; i=$((i+1)); done", "shell": "/bin/sh"}, me(t), 60))
	ur := waitResult(t, a, "utf")
	t.Logf("utf result %+v chunks=%d", ur, len(a.messages(protocol.TypeCommandOutput, "utf")))
	for _, m := range a.messages(protocol.TypeCommandOutput, "utf") {
		if !utf8.ValidString(m.(protocol.CommandOutput).Chunk) {
			t.Fatal("invalid UTF-8 chunk")
		}
	}
	if got := output(a, "utf", "stdout"); got != strings.Repeat("é", 40000) {
		t.Fatalf("utf8 output mismatch: %d bytes", len(got))
	}
}

func TestRunAs(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil) // nobody logged in
	run(a, s, batch("u1", "shell", map[string]string{"script": "true"}, "consoleUser", 10))
	if r := waitResult(t, a, "u1"); r.Status != protocol.CmdFailed || !strings.HasPrefix(*r.Error, "noConsoleUser") {
		t.Fatalf("%+v", r)
	}
	if os.Geteuid() != 0 {
		run(a, s, batch("u2", "shell", map[string]string{"script": "true"}, "root", 10))
		if r := waitResult(t, a, "u2"); r.Status != protocol.CmdFailed || !strings.Contains(*r.Error, "requires the agent to run as root") {
			t.Fatalf("%+v", r)
		}
	}
	name := me(t)
	b, _ := testAgent(t, s, &name)
	run(b, s, batch("u3", "shell", map[string]string{"script": "id -un", "shell": "/bin/sh"}, "consoleUser", 10))
	if r := waitResult(t, b, "u3"); r.Status != protocol.CmdSucceeded || output(b, "u3", "stdout") != name+"\n" {
		t.Fatalf("%+v %q", r, output(b, "u3", "stdout"))
	}
}

func TestSetAndResetConfig(t *testing.T) {
	s := newSigner()
	a, p := testAgent(t, s, nil)
	run(a, s, batch("sc1", "setConfig", map[string]any{"patch": map[string]any{"heartbeatIntervalSec": 20, "reconnectMaxSec": 30}}, "root", 10))
	if r := waitResult(t, a, "sc1"); r.Status != protocol.CmdSucceeded {
		t.Fatalf("%+v", r)
	}
	cfg, _ := LoadConfig(a.Paths.ConfigFile)
	if cfg.HeartbeatIntervalSec != 20 || cfg.ReconnectMaxSec != 30 || cfg.HubURL != "http://hub.test" {
		t.Fatalf("saved %+v", cfg)
	}
	time.Sleep(700 * time.Millisecond)
	p.mu.Lock()
	restarts := p.restart
	p.mu.Unlock()
	if restarts != 1 {
		t.Fatalf("restart hook called %d times", restarts)
	}
	for id, patch := range map[string]map[string]any{
		"sc2": {"hubURL": "http://evil"},        // only via the move flow
		"sc3": {"heartbeatIntervalSec": 1},      // out of range
		"sc4": {"notAField": true},              // unknown field
		"sc5": {"bufferMaxMB": "ten megabytes"}, // wrong type
	} {
		run(a, s, batch(id, "setConfig", map[string]any{"patch": patch}, "root", 10))
		if r := waitResult(t, a, id); r.Status != protocol.CmdFailed {
			t.Fatalf("%s accepted: %+v", id, r)
		}
	}
	run(a, s, batch("rc1", "resetConfig", map[string]any{}, "root", 10))
	waitResult(t, a, "rc1")
	cfg, _ = LoadConfig(a.Paths.ConfigFile)
	want := protocol.DefaultAgentConfig()
	want.HubURL = "http://hub.test"
	if cfg.AgentConfig != want {
		t.Fatalf("reset: %+v", cfg)
	}
}

func TestRebootUsesHookAndRecordsPowerEvent(t *testing.T) {
	s := newSigner()
	a, p := testAgent(t, s, nil)
	run(a, s, batch("rb", "reboot", map[string]int{"delaySec": 0}, "root", 10))
	if r := waitResult(t, a, "rb"); r.Status != protocol.CmdSucceeded {
		t.Fatalf("%+v", r)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		n := len(p.actions)
		p.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(p.actions) != 1 || p.actions[0] != "reboot" {
		t.Fatalf("power actions %v", p.actions)
	}
	recs := a.Buffer.After(0, 10)
	if len(recs) == 0 || recs[len(recs)-1].Type != protocol.TypePower || !strings.Contains(string(recs[len(recs)-1].Payload), "willRestart") {
		t.Fatalf("no willRestart recorded: %+v", recs)
	}
	run(a, s, batch("rb2", "reboot", map[string]int{"delaySec": 99999}, "root", 10))
	if r := waitResult(t, a, "rb2"); r.Status != protocol.CmdFailed {
		t.Fatalf("bad delay accepted: %+v", r)
	}
}

func TestPinKeys(t *testing.T) {
	s1, s2 := newSigner(), newSigner()
	offered := []protocol.AdminKey{s1.admin, s2.admin}
	if k, err := PinKeys(offered, nil); err != nil || len(k) != 2 {
		t.Fatalf("tofu: %v %v", k, err)
	}
	if k, err := PinKeys(offered, []string{strings.ToUpper(s2.admin.KeyID)}); err != nil || len(k) != 1 || k[0].KeyID != s2.admin.KeyID {
		t.Fatalf("pinned: %v %v", k, err)
	}
	if _, err := PinKeys(offered, []string{newSigner().admin.KeyID}); err == nil {
		t.Fatal("unknown fingerprint accepted")
	}
}
