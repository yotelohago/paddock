package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
)

// failingTokens is a token store whose lookups fail (a database error).
type failingTokens struct{}

func (failingTokens) GetAdminToken(context.Context, string) (store.AdminToken, error) {
	return store.AdminToken{}, errors.New("database is locked")
}

func (failingTokens) RetireOlderAdminTokens(context.Context, string, time.Time) (int64, error) {
	return 0, errors.New("database is locked")
}

// A caller the hub can't look up is no one: never the static token. A
// lookup error is a 500 on the vault (read and write), the vault is left as
// it was, and nothing else is served either.
func TestCallerLookupFailureIsNeverTheStaticToken(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.api.Vault = &VaultStore{Dir: dir}
	mac := newSigner(t)
	pr := h.pair(t, mac, "Alex's Mac")
	if c, _, _ := h.vaultReq("PUT", pr.AdminToken, 0, fullVault(mac.keyID, nil)); c != 200 {
		t.Fatalf("create: %d", c)
	}
	before, _ := os.ReadFile(filepath.Join(dir, vaultFile))

	h.api.Admin = &auth.Tokens{Store: failingTokens{}, Static: auth.NewStaticAdmin(adminToken)}
	if c, _, _ := h.vaultReq("GET", pr.AdminToken, 0, nil); c != http.StatusInternalServerError {
		t.Fatalf("read with a failing lookup: %d, want 500", c)
	}
	if c, _, _ := h.vaultReq("PUT", pr.AdminToken, 1, vaultDoc("v1", 0)); c != http.StatusInternalServerError {
		t.Fatalf("write with a failing lookup: %d, want 500", c)
	}
	if c := h.do("GET", "/api/v1/hub", pr.AdminToken, nil, nil); c != http.StatusInternalServerError {
		t.Fatalf("hub info with a failing lookup: %d, want 500", c)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, vaultFile)); !bytes.Equal(before, after) {
		t.Fatal("the vault changed")
	}
	// The static token itself still works (it needs no lookup).
	if c, _, _ := h.vaultReq("GET", adminToken, 0, nil); c != 200 {
		t.Fatalf("static token: %d", c)
	}
}

// A request whose context is already cancelled can't be resolved: the
// device's write is refused, not taken as the hub owner's.
func TestCancelledRequestIsNotTheStaticToken(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	h.api.Vault = &VaultStore{Dir: dir}
	mac, other := newSigner(t), newSigner(t)
	prMac := h.pair(t, mac, "Alex's Mac")
	prOther := h.pair(t, other, "Alex's old Mac")
	if c, _, _ := h.vaultReq("PUT", prMac.AdminToken, 0, fullVault(mac.keyID, nil)); c != 200 {
		t.Fatalf("create: %d", c)
	}
	before, _ := os.ReadFile(filepath.Join(dir, vaultFile))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequestWithContext(ctx, "PUT", "/api/v1/vault", bytes.NewReader(vaultDoc("v1", 0)))
	req.Header.Set("Authorization", "Bearer "+prOther.AdminToken)
	req.Header.Set("If-Match", "1")
	rec := httptest.NewRecorder()
	h.api.Routes().ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Fatalf("a cancelled device request wrote the vault")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, vaultFile)); !bytes.Equal(before, after) {
		t.Fatal("the vault changed")
	}
}

// A Principal that isn't resolved (zero value) has no scope at all.
func TestZeroPrincipalHasNoScope(t *testing.T) {
	p := auth.Principal{Scopes: []string{"vaultWrite"}}
	if p.Has("vaultWrite") || p.Static() {
		t.Fatal("an unresolved principal has rights")
	}
	if _, ok := p.Device(); ok {
		t.Fatal("an unresolved principal is a device")
	}
}

// Audit lines are written even when the request's context is cancelled.
func TestAuditSurvivesCancelledContext(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	summary := "x"
	if err := h.st.AddAudit(ctx, store.Audit{At: h.clock.Now(), Actor: "a", Action: "test.cancelled", Targets: []string{}, Summary: &summary}); err != nil {
		t.Fatalf("audit with a cancelled context: %v", err)
	}
	got, err := h.st.ListAuditByAction(context.Background(), "test.cancelled", 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("audit: %v %d", err, len(got))
	}
}
