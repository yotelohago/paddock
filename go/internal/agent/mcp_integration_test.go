//go:build !readonly

package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// LLM access (SPEC §20): with PADDOCK_MCP=on the hub answers MCP at /mcp
// for scoped mt_ tokens: read-only tools, scope checks, revocation, rate limit.
func TestMCPEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	t.Setenv("PADDOCK_MCP", "on")
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	defer startHub(t, addr, db)()
	hub := "https://" + addr

	var et protocol.EnrollmentTokenResponse
	post(t, hub+"/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	creds, err := agent.Enroll(context.Background(), paths, pinnedConfig(), hub, et.Token, nil, &fakePlatform{})
	if err != nil {
		t.Fatal(err)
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
		adminGetTok(t, addr, adminToken, "/api/v1/machines/"+creds.AgentID, &d)
		return d.Machine.Status == "online"
	})

	// Bad requests are refused before anything else.
	if c := post(t, hub+"/api/v1/mcp-tokens", adminToken, protocol.MCPTokenRequest{Name: "x", Scopes: []string{"vault:read"}, ExpiresInDays: 30}, nil); c != 400 {
		t.Fatalf("unknown scope: %d", c)
	}
	var created protocol.MCPTokenCreated
	if c := post(t, hub+"/api/v1/mcp-tokens", adminToken, protocol.MCPTokenRequest{Name: "Claude Desktop", Scopes: []string{protocol.ScopeMachinesRead}, ExpiresInDays: 30}, &created); c != 201 {
		t.Fatalf("create: %d", c)
	}
	tok := created.Token
	if !strings.HasPrefix(tok, "mt_") || created.Info.Name != "Claude Desktop" {
		t.Fatalf("created %+v", created.Info)
	}

	rpc := func(token string, id int, method string, params any) (int, map[string]any) {
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		req, _ := http.NewRequest("POST", hub+"/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := hubClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	result := func(m map[string]any) map[string]any { r, _ := m["result"].(map[string]any); return r }

	// The admin token isn't an MCP token.
	if c, _ := rpc(adminToken, 1, "initialize", map[string]any{}); c != 401 {
		t.Fatalf("admin token on /mcp: %d", c)
	}
	c, init := rpc(tok, 1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test"}})
	if c != 200 || result(init)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize %d %v", c, init)
	}
	// Only the tools this token's scopes allow are listed.
	_, list := rpc(tok, 2, "tools/list", map[string]any{})
	var names []string
	for _, x := range result(list)["tools"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if strings.Contains(strings.Join(names, ","), "audit_log") || !strings.Contains(strings.Join(names, ","), "list_machines") {
		t.Fatalf("tools %v", names)
	}
	_, call := rpc(tok, 3, "tools/call", map[string]any{"name": "list_machines", "arguments": map[string]any{}})
	r := result(call)
	sc, _ := r["structuredContent"].(map[string]any)
	if r["isError"] != false || sc == nil || sc["untrustedDataNote"] == nil || !strings.Contains(toJSON(sc), creds.AgentID) {
		t.Fatalf("list_machines %v", call)
	}
	// Inventory needs inventory:read.
	_, gm := rpc(tok, 4, "tools/call", map[string]any{"name": "get_machine", "arguments": map[string]any{"machine": creds.AgentID}})
	if !strings.Contains(toJSON(result(gm)), "lacks inventory:read") {
		t.Fatalf("get_machine without inventory:read %v", gm)
	}
	// A tool outside the scopes is an error result (and audited).
	_, denied := rpc(tok, 5, "tools/call", map[string]any{"name": "audit_log", "arguments": map[string]any{}})
	if result(denied)["isError"] != true {
		t.Fatalf("audit_log without scope %v", denied)
	}
	var audit []protocol.AuditEntry
	adminGetTok(t, addr, adminToken, "/api/v1/audit?limit=20", &audit)
	calls := 0
	for _, e := range audit {
		if e.Action == "mcp.call" && strings.Contains(e.Actor, "Claude Desktop") {
			calls++
			if strings.Contains(toJSON(e), tok) {
				t.Fatal("the token is in the audit log")
			}
		}
	}
	if calls != 3 {
		t.Fatalf("audited calls: %d", calls)
	}

	// Revoked: refused.
	req, _ := http.NewRequest("DELETE", hub+"/api/v1/mcp-tokens/"+created.Info.ID, nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	if resp, err := hubClient.Do(req); err != nil || resp.StatusCode != 204 {
		t.Fatalf("revoke: %v %v", err, resp)
	}
	if c, _ := rpc(tok, 6, "ping", nil); c != 401 {
		t.Fatalf("revoked token: %d", c)
	}

	// Rate limit: a burst well over 20 requests gets 429s.
	var fresh protocol.MCPTokenCreated
	post(t, hub+"/api/v1/mcp-tokens", adminToken, protocol.MCPTokenRequest{Name: "burst", Scopes: []string{protocol.ScopeMachinesRead}, ExpiresInDays: 1}, &fresh)
	limited := false
	for i := 0; i < 40 && !limited; i++ {
		c, _ := rpc(fresh.Token, i, "ping", nil)
		limited = c == http.StatusTooManyRequests
	}
	if !limited {
		t.Fatal("no rate limit")
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
