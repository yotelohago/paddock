package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestRateLimitRefills(t *testing.T) {
	s := &Server{Rate: 60}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	n := 0
	for s.allow("t", now) {
		n++
	}
	if n != 20 {
		t.Fatalf("burst %d", n)
	}
	if !s.allow("t", now.Add(time.Second)) || s.allow("t", now.Add(time.Second)) {
		t.Fatal("one request per second after the burst")
	}
	if !s.allow("other", now) {
		t.Fatal("buckets are per token")
	}
}

func TestOnlinePercent(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	evs := []store.StatusEvent{
		{From: "online", To: "offline", At: t0.Add(6 * time.Hour)},
		{From: "offline", To: "online", At: t0.Add(12 * time.Hour)},
	}
	if p := onlinePercent(evs, "online", t0, t0.Add(24*time.Hour)); p != 75 {
		t.Fatalf("%v", p)
	}
	if p := onlinePercent(nil, "offline", t0, t0.Add(time.Hour)); p != 0 {
		t.Fatalf("%v", p)
	}
}

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	plain, rec := auth.NewToken(auth.PrefixMCP)
	rec.CreatedAt = clk.Now()
	if err := st.CreateMCPToken(ctx, store.MCPToken{TokenRecord: rec, Name: "t", Scopes: []string{protocol.ScopeMachinesRead},
		ExpiresAt: clk.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return &Server{Store: st, Views: views.Loader{Store: st}, Clock: clk, Version: "test"}, plain
}

func send(t *testing.T, s *Server, token, origin, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "https://hub.test/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func TestTransportRules(t *testing.T) {
	s, tok := testServer(t)
	if w := send(t, s, tok, "https://evil.example", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", w.Code)
	}
	if w := send(t, s, tok, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); w.Code != http.StatusAccepted || w.Body.Len() != 0 {
		t.Fatalf("notification: %d %q", w.Code, w.Body.String())
	}
	if w := send(t, s, tok, "", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); !strings.Contains(w.Body.String(), "batches") {
		t.Fatalf("batch: %s", w.Body.String())
	}
	if w := send(t, s, tok, "", `{"jsonrpc":"2.0","id":1,"method":"nope"}`); !strings.Contains(w.Body.String(), "-32601") {
		t.Fatalf("unknown method: %s", w.Body.String())
	}
	if w := send(t, s, "mt_bad.token", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
	s.Clock.(*clock.Fake).Advance(2 * time.Hour)
	if w := send(t, s, tok, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "expired") {
		t.Fatalf("expired: %d %s", w.Code, w.Body.String())
	}
	get := httptest.NewRequest("GET", "https://hub.test/mcp", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, get)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
}
