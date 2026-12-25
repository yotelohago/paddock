package agent_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Enrolling a machine whose agent has connected again with a plain token
// keeps its record only with proof: the agent's current token, which it
// sends to the same hub. Without it (state gone, or anyone else quoting its
// hardware UUID) the hub refuses, and the real agent keeps its token.
func TestEnrollAgainNeedsTheCurrentAgentToken(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr := freePort(t)
	defer startHub(t, addr, filepath.Join(dir, "hub.db"))()
	hub := "https://" + addr
	newToken := func() string {
		req, _ := http.NewRequest("POST", hub+"/api/v1/enrollment-tokens", jsonBody(`{"uses":1,"expiresInHours":1}`))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := hubClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var et protocol.EnrollmentTokenResponse
		json.NewDecoder(resp.Body).Decode(&et)
		return et.Token
	}
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	first, err := agent.Enroll(context.Background(), paths, pinnedConfig(), hub, newToken(), nil, &fakePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	{ // the agent connects once
		a, err := agent.New(cfg, paths, &fakePlatform{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		waitFor(t, 10*time.Second, func() bool {
			var d protocol.MachineDetail
			adminGet(t, addr, "/api/v1/machines/"+first.AgentID, &d)
			return d.Machine.ConnectedAt != nil
		})
		stop()
		<-done
	}

	// Someone else with a plain token and this machine's identifiers.
	other := agent.DefaultPaths(filepath.Join(dir, "other"))
	if _, err := agent.Enroll(context.Background(), other, pinnedConfig(), hub, newToken(), nil, &fakePlatform{}); err == nil ||
		!strings.Contains(err.Error(), "409") || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("takeover without proof: %v", err)
	}
	if code := agentConnects(t, addr, first.AgentToken); code != http.StatusSwitchingProtocols {
		t.Fatalf("the real agent lost its token: %d", code)
	}
	// The same installation again (paddock agent enroll on this machine).
	again, err := agent.Enroll(context.Background(), paths, cfg, hub, newToken(), nil, &fakePlatform{})
	if err != nil || again.AgentID != first.AgentID {
		t.Fatalf("enroll again: %+v %v", again, err)
	}
	// State dropped first (--replace), the previous credentials passed along.
	cfg, _ = agent.LoadConfig(paths.ConfigFile)
	os.RemoveAll(paths.StateDir)
	third, err := agent.EnrollAgain(context.Background(), paths, cfg, hub, newToken(), nil, &fakePlatform{}, agent.Previous{Creds: again})
	if err != nil || third.AgentID != first.AgentID {
		t.Fatalf("enroll after --replace: %+v %v", third, err)
	}
	// The token goes only to the hub it belongs to.
	cfg.HubURL = "https://hub.example.com:8080"
	if _, err := agent.Enroll(context.Background(), paths, cfg, hub, newToken(), nil, &fakePlatform{}); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("token sent for another hub's URL: %v", err)
	}
}

// agentConnects returns the status of an agent WebSocket upgrade.
func agentConnects(t *testing.T, addr, token string) int {
	req, _ := http.NewRequest("GET", "https://"+addr+"/agent/v1/connect", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	resp, err := hubClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
