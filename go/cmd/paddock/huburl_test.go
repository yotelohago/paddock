package main

import (
	"context"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/agent"
)

// Enrolling (paddock agent enroll, service install) and the MCP bridge
// refuse a plain http:// hub before anything crosses the network.
func TestHubFlagRefusesPlainHTTP(t *testing.T) {
	paths := agent.DefaultPaths(t.TempDir())
	cfg := agent.DefaultConfig()
	for _, hub := range []string{"http://mini-01.local:8080", "http://192.0.2.10:8080"} {
		if err := applyHubTrust(&cfg, paths, hub, "", ""); err == nil || !strings.Contains(err.Error(), "--hub") {
			t.Errorf("enroll %s: %v", hub, err)
		}
	}
	if err := applyHubTrust(&cfg, paths, "https://hub.example:8080", "", ""); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PADDOCK_MCP_TOKEN", "mt_x.y")
	if err := mcpBridge(context.Background(), []string{"--hub", "http://hub.example:8080"}); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("mcp: %v", err)
	}
}
