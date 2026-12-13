package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func vaultDoc(id string, items int) []byte {
	it := make([]map[string]any, items)
	for i := range it {
		it[i] = map[string]any{"id": "i" + string(rune('a'+i)), "revision": 1}
	}
	b, _ := json.Marshal(map[string]any{"format": 1, "vaultId": id, "items": it, "wraps": []map[string]any{{"kind": "recovery"}}})
	return b
}

func TestVaultStorage(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	put := func(ifMatch string, body []byte) (int, string) {
		req := httptest.NewRequest("PUT", "/api/v1/vault", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		rec := httptest.NewRecorder()
		h.api.Routes().ServeHTTP(rec, req)
		return rec.Code, rec.Header().Get("ETag")
	}
	if c := h.do("GET", "/api/v1/vault", adminToken, nil, nil); c != 404 {
		t.Fatalf("no vault yet: %d", c)
	}
	if c, _ := put("", vaultDoc("v1", 1)); c != http.StatusPreconditionRequired {
		t.Fatalf("without If-Match: %d", c)
	}
	if c, _ := put("0", []byte(`{"hello":1}`)); c != 400 {
		t.Fatalf("garbage: %d", c)
	}
	if c, tag := put("0", vaultDoc("v1", 1)); c != 200 || tag != "1" {
		t.Fatalf("create: %d %q", c, tag)
	}
	// A stale writer gets 412 and the current revision.
	if c, tag := put("0", vaultDoc("v1", 2)); c != http.StatusPreconditionFailed || tag != "1" {
		t.Fatalf("stale: %d %q", c, tag)
	}
	if c, _ := put("1", vaultDoc("v2-other", 1)); c != http.StatusConflict {
		t.Fatalf("another vault: %d", c)
	}
	if c, tag := put("1", vaultDoc("v1", 2)); c != 200 || tag != "2" {
		t.Fatalf("update: %d %q", c, tag)
	}
	var got struct {
		Revision int             `json:"revision"`
		Document json.RawMessage `json:"document"`
	}
	if c := h.do("GET", "/api/v1/vault", adminToken, nil, &got); c != 200 || got.Revision != 2 || !strings.Contains(string(got.Document), `"vaultId":"v1"`) {
		t.Fatalf("get: %d %+v", c, got)
	}
	if c := h.do("GET", "/api/v1/vault", "", nil, nil); c != 401 {
		t.Fatalf("unauthenticated: %d", c)
	}
	// Reveal/copy events reach the audit log, without values.
	if c := h.do("POST", "/api/v1/vault/events", adminToken, map[string]string{"action": "reveal", "itemId": "ia"}, nil); c != 204 {
		t.Fatalf("event: %d", c)
	}
	if c := h.do("POST", "/api/v1/vault/events", adminToken, map[string]string{"action": "delete", "itemId": "ia"}, nil); c != 400 {
		t.Fatalf("bad event: %d", c)
	}
}
