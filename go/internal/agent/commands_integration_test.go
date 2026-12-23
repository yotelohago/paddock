//go:build !readonly

package agent_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

func post(t *testing.T, url, token string, body, out any) int {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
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

func TestSignedCommandEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	stop := startHub(t, addr, db)
	defer stop()
	hub := "https://" + addr

	// 1. A pairing code, as `paddock hub pairing-code` would create it.
	st, err := store.OpenSQLite(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	code, rec := auth.NewPairingCode(hubFingerprint)
	rec.CreatedAt = time.Now().UTC()
	st.CreatePairingCode(context.Background(), rec, rec.CreatedAt.Add(time.Minute), "")
	st.Close()

	// 2. The admin Mac pairs (a software P-256 key stands in for the Secure Enclave).
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	var pr protocol.PairResponse
	if c := post(t, hub+"/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: base64.StdEncoding.EncodeToString(raw), DeviceName: "Test Mac"}, &pr); c != 201 {
		t.Fatalf("pair %d", c)
	}

	// 3. Enroll with the key pinned (what the app's one-liner does).
	var et protocol.EnrollmentTokenResponse
	post(t, hub+"/api/v1/enrollment-tokens", pr.AdminToken, protocol.EnrollmentTokenRequest{Uses: 2, ExpiresInHours: 1}, &et)
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	if _, err := agent.Enroll(context.Background(), paths, pinnedConfig(), hub, et.Token, []string{"0123456789abcdef0123456789abcdef"}, &fakePlatform{}); err == nil ||
		!strings.Contains(err.Error(), "not offered by the hub") {
		t.Fatalf("enroll with a key the hub doesn't have must fail: %v", err)
	}
	creds, err := agent.Enroll(context.Background(), paths, pinnedConfig(), hub, et.Token, []string{signing.KeyID(raw)}, &fakePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	trust, _ := agent.LoadTrust(paths)
	if trust.HubID != pr.HubID || len(trust.AdminKeys) != 1 {
		t.Fatalf("trust %+v", trust)
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	a, err := agent.New(cfg, paths, &fakePlatform{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, 10*time.Second, func() bool {
		var d protocol.MachineDetail
		adminGetTok(t, addr, pr.AdminToken, "/api/v1/machines/"+creds.AgentID, &d)
		return d.Machine.Status == "online"
	})

	// 4. A signed shell command runs and its output comes back through the hub.
	u, _ := user.Current()
	now := time.Now().UTC()
	payload, _ := json.Marshal(protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-E2E", HubID: pr.HubID,
		Targets: []protocol.Target{{MachineID: creds.AgentID, CommandID: "C-E2E"}}, Kind: "shell",
		Args: e2eScript(), RunAs: e2eRunAs(u.Username),
		TimeoutSec: 30, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)})
	sum := sha256.Sum256(payload)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
	batch := protocol.Signed{Payload: base64.StdEncoding.EncodeToString(payload), KeyID: signing.KeyID(raw), Signature: base64.StdEncoding.EncodeToString(sig)}
	var cr protocol.CommandsResponse
	if c := post(t, hub+"/api/v1/commands", pr.AdminToken, protocol.CommandsRequest{Batch: batch}, &cr); c != 201 || cr.Commands[0].Status != "sent" {
		t.Fatalf("create %d %+v", c, cr)
	}
	var d protocol.CommandDetail
	waitFor(t, 15*time.Second, func() bool {
		adminGetTok(t, addr, pr.AdminToken, "/api/v1/commands/C-E2E", &d)
		return d.Command.Status == "succeeded"
	})
	if !strings.HasPrefix(strings.ReplaceAll(d.Stdout, "\r\n", "\n"), "hello-from-paddock\n") || d.Command.ExitCode == nil || *d.Command.ExitCode != 0 || d.Command.AcceptedAt == nil {
		t.Fatalf("detail %+v", d)
	}

	// 5. A second admin Mac (SPEC §4.1): pending until the first approves it with a
	// signed key set; then the running agent trusts it, without re-enrolling.
	signWith := func(k *ecdsa.PrivateKey, v any) protocol.Signed {
		b, _ := json.Marshal(v)
		sum := sha256.Sum256(b)
		sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
		r := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
		return protocol.Signed{Payload: base64.StdEncoding.EncodeToString(b), KeyID: signing.KeyID(r), Signature: base64.StdEncoding.EncodeToString(sig)}
	}
	st, _ = store.OpenSQLite(context.Background(), db)
	code2, rec2 := auth.NewPairingCode(hubFingerprint)
	rec2.CreatedAt = time.Now().UTC()
	st.CreatePairingCode(context.Background(), rec2, rec2.CreatedAt.Add(time.Minute), "")
	st.Close()
	key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw2 := elliptic.Marshal(elliptic.P256(), key2.X, key2.Y)
	var pr2 protocol.PairResponse
	if c := post(t, hub+"/api/v1/pair", "", protocol.PairRequest{Code: code2, AdminPublicKey: base64.StdEncoding.EncodeToString(raw2), DeviceName: "Second Mac"}, &pr2); c != 201 || pr2.Approved {
		t.Fatalf("pair second Mac: %d approved=%v", c, pr2.Approved)
	}
	shell := func(id string) protocol.BatchPayload {
		now := time.Now().UTC()
		return protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: pr.HubID,
			Targets: []protocol.Target{{MachineID: creds.AgentID, CommandID: id}}, Kind: "shell",
			Args: e2eScript(), RunAs: e2eRunAs(u.Username),
			TimeoutSec: 30, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	}
	if c := post(t, hub+"/api/v1/commands", pr2.AdminToken, protocol.CommandsRequest{Batch: signWith(key2, shell("C-PENDING"))}, nil); c != 403 {
		t.Fatalf("a pending Mac's command: %d", c)
	}
	keys := []protocol.AdminKey{{KeyID: signing.KeyID(raw), PublicKey: base64.StdEncoding.EncodeToString(raw)},
		{KeyID: signing.KeyID(raw2), PublicKey: base64.StdEncoding.EncodeToString(raw2)}}
	v1 := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: pr.HubID, Version: 1, Keys: keys, IssuedAt: time.Now().UTC()}
	if c := post(t, hub+"/api/v1/admin-devices/keyset", pr.AdminToken, signWith(key, v1), nil); c != 200 {
		t.Fatalf("approve second Mac: %d", c)
	}
	waitFor(t, 10*time.Second, func() bool {
		tr, _ := agent.LoadTrust(paths)
		return tr.KeySetVersion == 1 && len(tr.AdminKeys) == 2
	})
	if c := post(t, hub+"/api/v1/commands", pr2.AdminToken, protocol.CommandsRequest{Batch: signWith(key2, shell("C-SECOND"))}, nil); c != 201 {
		t.Fatalf("second Mac's command: %d", c)
	}
	waitFor(t, 15*time.Second, func() bool {
		adminGetTok(t, addr, pr2.AdminToken, "/api/v1/commands/C-SECOND", &d)
		return d.Command.Status == "succeeded"
	})

	// 6. The second Mac removes the first: the agent drops the first key.
	v2 := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: pr.HubID, Version: 2, Keys: keys[1:], IssuedAt: time.Now().UTC()}
	if c := post(t, hub+"/api/v1/admin-devices/keyset", pr2.AdminToken, signWith(key2, v2), nil); c != 200 {
		t.Fatalf("remove first Mac: %d", c)
	}
	waitFor(t, 10*time.Second, func() bool {
		tr, _ := agent.LoadTrust(paths)
		return tr.KeySetVersion == 2 && len(tr.AdminKeys) == 1 && tr.AdminKeys[0].KeyID == signing.KeyID(raw2)
	})
}

func adminGetTok(t *testing.T, addr, token, path string, out any) {
	req, _ := http.NewRequest("GET", "https://"+addr+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := hubClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(out)
}

// The end-to-end command: a POSIX shell script, or PowerShell on Windows
// (where commands run as LocalSystem, the service account).
func e2eScript() json.RawMessage {
	if runtime.GOOS == "windows" {
		return json.RawMessage(`{"script":"Write-Output hello-from-paddock; $PSVersionTable.PSVersion.Major"}`)
	}
	return json.RawMessage(`{"script":"echo hello-from-paddock; uname -s","shell":"/bin/sh"}`)
}

func e2eRunAs(me string) string {
	if runtime.GOOS == "windows" {
		return "root"
	}
	return me
}
