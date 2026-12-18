package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// redactingServer: one machine with an inventory, and a token that hides everything.
func redactingServer(t *testing.T, redact []string) (*Server, string) {
	t.Helper()
	s, _ := testServer(t)
	ctx := context.Background()
	now := s.Clock.Now()
	_, trec := auth.NewToken(auth.PrefixAgent)
	if _, err := s.Store.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "01JTESTMACHINE0000000000A1", HardwareUUID: "HW-1",
		Hostname: "finance-db-01.corp.example", AgentToken: trec, Now: now}); err != nil {
		t.Fatal(err)
	}
	s.Store.UpdateMachine(ctx, "01JTESTMACHINE0000000000A1", func(m *store.Machine) error {
		m.DisplayName = "Finance DB"
		m.Notes = "primary at 10.20.30.40, backup finance-db-02; owner Jane Roe"
		return nil
	})
	inv := protocol.Inventory{Hostname: "finance-db-01.corp.example", ComputerName: "Finance DB", OSVersion: "10.0.19045.1",
		Interfaces: []protocol.Interface{{Name: "en0", IPv4: []string{"10.20.30.40"}, IPv6: []string{"fe80::1c2b:3aff:fe4d:5e6f"}}},
		LocalUsers: []protocol.LocalUser{{Name: "jroe", FullName: "Jane Roe", Home: "/home/jroe"}, {Name: "root"}}, AgentVersion: "0.3.0"}
	raw, _ := json.Marshal(inv)
	if err := s.Store.SetInventory(ctx, "01JTESTMACHINE0000000000A1", now, raw); err != nil {
		t.Fatal(err)
	}
	plain, rec := auth.NewToken(auth.PrefixMCP)
	rec.CreatedAt = now
	if err := s.Store.CreateMCPToken(ctx, store.MCPToken{TokenRecord: rec, Name: "redacted", Redact: redact,
		Scopes: []string{protocol.ScopeMachinesRead, protocol.ScopeInventoryRead}, ExpiresAt: now.Add(24 * 3600e9)}); err != nil {
		t.Fatal(err)
	}
	return s, plain
}

func callTool(t *testing.T, s *Server, token, tool string, args any) string {
	t.Helper()
	a, _ := json.Marshal(args)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + string(a) + `}}`
	w := send(t, s, token, "", body)
	if w.Code != 200 {
		t.Fatalf("%s: %d %s", tool, w.Code, w.Body.String())
	}
	return w.Body.String()
}

var all = []string{protocol.RedactHostnames, protocol.RedactIPs, protocol.RedactUsernames}

func TestRedactionHidesHostsIPsAndUsers(t *testing.T) {
	s, tok := redactingServer(t, all)
	out := callTool(t, s, tok, "get_machine", map[string]any{"machine": "01JTESTMACHINE0000000000A1"})
	for _, secret := range []string{"finance-db-01", "corp.example", "Finance DB", "10.20.30.40", "fe80::", "jroe", "Jane Roe"} {
		if strings.Contains(out, secret) {
			t.Errorf("leaked %q in %s", secret, out)
		}
	}
	for _, kept := range []string{"01JTESTMACHINE0000000000A1", "host-", "ip-", "user-", "\"root\"", "10.0.19045.1", "redactionNote"} {
		if !strings.Contains(out, kept) {
			t.Errorf("missing %q in %s", kept, out)
		}
	}
	// "finance-db-02" isn't a machine: an unknown name in free text stays.
	if !strings.Contains(out, "finance-db-02") {
		t.Errorf("over-redacted an unknown name: %s", out)
	}
}

func TestPseudonymsAreStableAndWorkAsArguments(t *testing.T) {
	s, tok := redactingServer(t, all)
	list := callTool(t, s, tok, "list_machines", map[string]any{})
	p := pseudonymRe.FindString(list)
	if !strings.HasPrefix(p, "host-") {
		t.Fatalf("no host pseudonym in %s", list)
	}
	if again := callTool(t, s, tok, "list_machines", map[string]any{}); !strings.Contains(again, p) {
		t.Fatal("pseudonym changed between calls")
	}
	// The LLM looks the machine up by its pseudonym.
	got := callTool(t, s, tok, "get_machine", map[string]any{"machine": p})
	if !strings.Contains(got, "01JTESTMACHINE0000000000A1") || strings.Contains(got, "isError\":true") {
		t.Fatalf("lookup by pseudonym: %s", got)
	}
	// Another token sees other pseudonyms.
	s2, tok2 := redactingServer(t, all)
	if strings.Contains(callTool(t, s2, tok2, "list_machines", map[string]any{}), p) {
		t.Fatal("pseudonyms shared across tokens")
	}
}

func TestOnlyWhatTheTokenAsksFor(t *testing.T) {
	s, tok := redactingServer(t, []string{protocol.RedactIPs})
	out := callTool(t, s, tok, "get_machine", map[string]any{"machine": "finance-db-01.corp.example"})
	if strings.Contains(out, "10.20.30.40") || !strings.Contains(out, "finance-db-01") || !strings.Contains(out, "jroe") {
		t.Fatalf("ips only: %s", out)
	}
	s3, tok3 := redactingServer(t, nil)
	if out := callTool(t, s3, tok3, "get_machine", map[string]any{"machine": "Finance DB"}); !strings.Contains(out, "10.20.30.40") || strings.Contains(out, "redactionNote") {
		t.Fatalf("no redaction: %s", out)
	}
}

func TestErrorsDontLeak(t *testing.T) {
	s, tok := redactingServer(t, all)
	p := pseudonymRe.FindString(callTool(t, s, tok, "list_machines", map[string]any{}))
	out := callTool(t, s, tok, "status_history", map[string]any{"machine": p, "hours": 1})
	if strings.Contains(out, "finance-db-01") {
		t.Fatalf("leaked: %s", out)
	}
}

func TestRedactText(t *testing.T) {
	r := &redactor{key: []byte("k"), ips: true, users: true, exact: map[string]string{}, reverse: map[string]string{}}
	cases := map[string]bool{ // text → should change
		"ping 192.168.1.20 ok":       true,
		"version 1.2.3":              false,
		"10.0.0.256":                 false,
		"listen [2001:db8::42]:443":  true,
		"time 12:30:45":              false,
		"mac aa:bb:cc:dd:ee:ff":      false,
		"loopback 127.0.0.1 and ::1": false,
		"cd /Users/alice/Projects":   true,
		"C:\\Users\\bob\\Desktop":    true,
		"/Users/Shared/x":            false,
	}
	for in, change := range cases {
		if got := r.redactText(in, false); (got != in) != change {
			t.Errorf("%q → %q", in, got)
		}
	}
	if got := r.redactText("10.0.19045.1", true); got != "10.0.19045.1" {
		t.Errorf("version field: %q", got)
	}
	if got := r.redactText("1.2.3.4 build", true); got != "1.2.3.4 build" {
		t.Errorf("version-like field touched: %q", got)
	}
}
