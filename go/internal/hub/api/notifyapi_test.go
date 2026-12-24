package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// fakeNtfy records what the hub posts to an ntfy server.
type fakeNtfy struct {
	mu   sync.Mutex
	got  []map[string]any
	srv  *httptest.Server
	seen chan struct{}
}

func newFakeNtfy(t *testing.T) *fakeNtfy {
	f := &fakeNtfy{seen: make(chan struct{}, 100)}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		f.mu.Lock()
		f.got = append(f.got, m)
		f.mu.Unlock()
		f.seen <- struct{}{}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (h *harness) post(path, token string, body string) (*http.Response, string) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.srv.URL+path, bytes.NewBufferString(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func notifyHarness(t *testing.T) (*harness, *fakeNtfy, string) {
	h := newHarness(t)
	n, err := notify.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	n.AllowLocal = func() bool { return true } // test servers are on loopback
	n.Now = h.clock.Now
	ntfy := newFakeNtfy(t)
	if _, err := n.Put([]protocol.NotifyChannel{
		{Name: "Phone", Type: protocol.ChannelNtfy, Enabled: true, MinSeverity: "warning", Server: ntfy.srv.URL, Topic: "alex-alerts"},
		{Name: "Pager", Type: protocol.ChannelNtfy, Enabled: true, MinSeverity: "critical", Server: ntfy.srv.URL, Topic: "alex-pager"},
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go n.Run(ctx)
	h.api.Notify = n
	var created protocol.MCPTokenCreated
	if code := h.do("POST", "/api/v1/notify-tokens", adminToken, protocol.NotifyTokenRequest{Name: "Backup scripts", ExpiresInDays: 30}, &created); code != 201 {
		t.Fatalf("create token: %d", code)
	}
	if !strings.HasPrefix(created.Token, auth.PrefixNotify) || len(created.Info.Scopes) != 1 || created.Info.Scopes[0] != protocol.ScopeNotify {
		t.Fatalf("%+v", created.Info)
	}
	return h, ntfy, created.Token
}

func (f *fakeNtfy) wait(t *testing.T, n int) []map[string]any {
	t.Helper()
	for range n {
		select {
		case <-f.seen:
		case <-time.After(5 * time.Second):
			t.Fatalf("ntfy got %d of %d", len(f.got), n)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any{}, f.got...)
}

func TestNotifyAPISendsThroughChannels(t *testing.T) {
	h, ntfy, tok := notifyHarness(t)
	ev := h.dial("/api/v1/events", adminToken)
	defer ev.CloseNow()

	resp, body := h.post("/api/v1/notify", tok, `{"title":"Backup finished","message":"**ok** in 4 min","group":"backups"}`)
	if resp.StatusCode != 202 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	var res protocol.NotifyResponse
	json.Unmarshal([]byte(body), &res)
	if res.Channels != 1 || !strings.HasPrefix(res.ID, "nf_") {
		t.Fatalf("normal priority skips the critical-only channel: %+v", res)
	}
	got := ntfy.wait(t, 1)
	if got[0]["topic"] != "alex-alerts" || got[0]["title"] != "[backups] Backup finished" || got[0]["markdown"] != true || got[0]["priority"] != float64(3) {
		t.Fatalf("%v", got[0])
	}
	var posted protocol.Notification
	nextEvent(t, ev, protocol.TypeNotificationPosted, &posted)
	if posted.ID != res.ID || posted.TokenName != "Backup scripts" || posted.Group != "backups" {
		t.Fatalf("%+v", posted)
	}

	resp, body = h.post("/api/v1/notify", tok, `{"title":"Disk almost full","message":"5% free","priority":"critical"}`)
	json.Unmarshal([]byte(body), &res)
	if resp.StatusCode != 202 || res.Channels != 2 {
		t.Fatalf("critical reaches both: %d %s", resp.StatusCode, body)
	}
	ntfy.wait(t, 2)

	// The apps read them back, and each use is in the audit log.
	var list []protocol.Notification
	h.do("GET", "/api/v1/notifications", adminToken, nil, &list)
	if len(list) != 2 || list[0].Title != "Disk almost full" || list[1].Message != "**ok** in 4 min" {
		t.Fatalf("%+v", list)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	uses := 0
	for _, a := range audit {
		if a.Action == "notify.message" {
			uses++
			if !strings.Contains(a.Actor, "Backup scripts") {
				t.Fatalf("actor %q", a.Actor)
			}
		}
		if a.Summary != nil && strings.Contains(*a.Summary, tok) {
			t.Fatal("audit holds the token")
		}
	}
	if uses != 2 {
		t.Fatalf("audited uses: %d", uses)
	}
}

func TestNotifyAPIAuthAndScope(t *testing.T) {
	h, _, tok := notifyHarness(t)
	msg := `{"title":"x","message":"y"}`
	for name, bad := range map[string]string{
		"none":         "",
		"admin token":  adminToken,
		"garbage":      "nt_nope.nope",
		"wrong secret": tok[:len(tok)-4] + "AAAA",
		"mcp prefix":   "mt_" + strings.TrimPrefix(tok, "nt_"),
	} {
		if resp, _ := h.post("/api/v1/notify", bad, msg); resp.StatusCode != 401 {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
	}
	// An MCP token (other scopes) can't send, even renamed nt_.
	plain, rec := auth.NewToken(auth.PrefixMCP)
	rec.CreatedAt = h.clock.Now()
	h.st.CreateMCPToken(context.Background(), store.MCPToken{TokenRecord: rec, Name: "llm", Scopes: []string{protocol.ScopeMachinesRead},
		ExpiresAt: h.clock.Now().Add(time.Hour)})
	if resp, _ := h.post("/api/v1/notify", "nt_"+strings.TrimPrefix(plain, "mt_"), msg); resp.StatusCode != 401 {
		t.Fatalf("MCP token: %d", resp.StatusCode)
	}
	// The token can't reach the admin API.
	if code := h.do("GET", "/api/v1/machines", tok, nil, nil); code != 401 {
		t.Fatalf("admin API with a notify token: %d", code)
	}
	// Notify tokens stay out of the MCP list, and the other way round.
	var mcp, nt []protocol.MCPToken
	h.do("GET", "/api/v1/mcp-tokens", adminToken, nil, &mcp)
	h.do("GET", "/api/v1/notify-tokens", adminToken, nil, &nt)
	if len(mcp) != 1 || mcp[0].Name != "llm" || len(nt) != 1 || nt[0].Name != "Backup scripts" {
		t.Fatalf("mcp %+v notify %+v", mcp, nt)
	}
	if code := h.do("DELETE", "/api/v1/notify-tokens/"+mcp[0].ID, adminToken, nil, nil); code != 404 {
		t.Fatalf("revoking an MCP token here: %d", code)
	}
	// Revoked and expired tokens stop working.
	if code := h.do("DELETE", "/api/v1/notify-tokens/"+nt[0].ID, adminToken, nil, nil); code != 204 {
		t.Fatalf("revoke %d", code)
	}
	if resp, body := h.post("/api/v1/notify", tok, msg); resp.StatusCode != 401 || !strings.Contains(body, "revoked") {
		t.Fatalf("revoked: %d %s", resp.StatusCode, body)
	}
	var c2 protocol.MCPTokenCreated
	h.do("POST", "/api/v1/notify-tokens", adminToken, protocol.NotifyTokenRequest{Name: "short", ExpiresInDays: 1}, &c2)
	h.clock.Advance(25 * time.Hour)
	if resp, body := h.post("/api/v1/notify", c2.Token, msg); resp.StatusCode != 401 || !strings.Contains(body, "expired") {
		t.Fatalf("expired: %d %s", resp.StatusCode, body)
	}
	// Token admin needs an admin.
	if code := h.do("POST", "/api/v1/notify-tokens", tok, protocol.NotifyTokenRequest{Name: "x", ExpiresInDays: 1}, nil); code != 401 {
		t.Fatalf("create with a notify token: %d", code)
	}
}

func TestNotifyAPIValidation(t *testing.T) {
	h, _, tok := notifyHarness(t)
	for _, body := range []string{
		`{"title":"","message":"y"}`,
		`{"title":"x","message":""}`,
		`{"title":"x","message":"y","priority":"urgent"}`,
		`{"title":"x","message":"y","group":"a b"}`,
		`{"title":"x","message":"y","machineId":"01JEKY000000000000000NONE0"}`,
		`{"title":"x","message":"y","unknown":1}`,
		`not json`,
		`{"title":"` + strings.Repeat("t", 201) + `","message":"y"}`,
	} {
		if resp, out := h.post("/api/v1/notify", tok, body); resp.StatusCode != 400 {
			t.Fatalf("%.40s: %d %s", body, resp.StatusCode, out)
		}
	}
}

func TestNotifyAPIRateLimit(t *testing.T) {
	h, ntfy, tok := notifyHarness(t)
	msg := `{"title":"x","message":"y","priority":"low"}`
	for i := range notifyBurst {
		if resp, body := h.post("/api/v1/notify", tok, msg); resp.StatusCode != 202 {
			t.Fatalf("message %d: %d %s", i, resp.StatusCode, body)
		}
	}
	ntfy.wait(t, notifyBurst)
	for range 3 {
		resp, _ := h.post("/api/v1/notify", tok, msg)
		if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
			t.Fatalf("over the burst: %d", resp.StatusCode)
		}
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	limited := 0
	for _, a := range audit {
		if a.Action == "notify.rate-limited" {
			limited++
		}
	}
	if limited != 1 {
		t.Fatalf("rate-limit audits: %d (once a minute)", limited)
	}
	h.clock.Advance(6 * time.Second) // 20 a minute: one more every 3 s
	if resp, _ := h.post("/api/v1/notify", tok, msg); resp.StatusCode != 202 {
		t.Fatalf("after waiting: %d", resp.StatusCode)
	}
	// An admin's test goes the same way, without a token.
	var res protocol.NotifyResponse
	if code := h.do("POST", "/api/v1/notifications/test", adminToken, nil, &res); code != 202 || res.Channels != 1 {
		t.Fatalf("test: %d %+v", code, res)
	}
}
