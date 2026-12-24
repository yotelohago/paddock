package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// pairFrom posts a pairing attempt as if from addr (RemoteAddr).
func (h *harness) pairFrom(t *testing.T, addr, code string, s *testSigner) int {
	t.Helper()
	b, _ := json.Marshal(protocol.PairRequest{Code: code, AdminPublicKey: s.pub, DeviceName: "Alex's Mac"})
	req := httptest.NewRequest("POST", "/api/v1/pair", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	h.srv.Config.Handler.ServeHTTP(rec, req)
	return rec.Code
}

// Wrong pairing codes are limited per source: one client (an IPv4 address,
// an IPv6 /64) can't block pairing for everyone else.
func TestPairingFailuresLimitedPerSource(t *testing.T) {
	h := newHarness(t)
	s := newSigner(t)
	for i := 0; i < pairMaxFailures; i++ {
		if c := h.pairFrom(t, "192.0.2.10:4000", "AAAA-AAAA", s); c != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := h.pairFrom(t, "192.0.2.10:4001", "AAAA-AAAA", s); c != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", c)
	}
	// Another address pairs with a real code meanwhile.
	if c := h.pairFrom(t, "192.0.2.20:4000", h.pairingCode(t), s); c != http.StatusCreated {
		t.Fatalf("another client: %d", c)
	}
	// IPv6 counts by /64.
	for i := 0; i < pairMaxFailures; i++ {
		h.pairFrom(t, fmt.Sprintf("[2001:db8:0:1::%x]:4000", i+1), "AAAA-AAAA", s)
	}
	if c := h.pairFrom(t, "[2001:db8:0:1::ffff]:4000", "AAAA-AAAA", s); c != http.StatusTooManyRequests {
		t.Fatalf("same /64: %d", c)
	}
	if c := h.pairFrom(t, "[2001:db8:0:2::1]:4000", "AAAA-AAAA", s); c != http.StatusUnauthorized {
		t.Fatalf("another /64: %d", c)
	}
}

// A live code that has absorbed too many wrong guesses (from any number of
// sources) is withdrawn; a new code works.
func TestPairingCodeWithdrawnAfterTooManyGuesses(t *testing.T) {
	h := newHarness(t)
	h.api.PairCodeMaxGuesses = 5
	s := newSigner(t)
	code := h.pairingCode(t)
	for i := 0; i < 5; i++ {
		if c := h.pairFrom(t, fmt.Sprintf("192.0.2.%d:4000", i+1), "AAAA-AAAA", s); c != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d", i, c)
		}
	}
	if c := h.pairFrom(t, "192.0.2.99:4000", code, s); c != http.StatusUnauthorized {
		t.Fatalf("the guessed-at code still pairs: %d", c)
	}
	if c := h.pairFrom(t, "192.0.2.99:4000", h.pairingCode(t), s); c != http.StatusCreated {
		t.Fatalf("a new code: %d", c)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit?limit=10", adminToken, nil, &audit)
	found := false
	for _, e := range audit {
		found = found || e.Action == "admin.pairingCodeWithdrawn"
	}
	if !found {
		t.Fatal("no audit entry for the withdrawn code")
	}
}
