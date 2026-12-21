package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/protocol"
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

func vaultWithRequests(wraps []map[string]any, reqs []map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"format": 1, "vaultId": "v1", "items": []any{}, "wraps": wraps, "requests": reqs})
	return b
}

// Every save tells the admin apps (vault.changed, who saved it, how many
// open requests); a new access request also goes to the notification
// channels, unless that's turned off.
func TestVaultChangedEventAndRequestNotification(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	var mu sync.Mutex
	var sent []string
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, string(b))
		mu.Unlock()
	}))
	t.Cleanup(ntfy.Close)
	n, err := notify.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	n.HubName, n.Now, n.HTTP = "lab-hub", time.Now, ntfy.Client()
	n.Put([]protocol.NotifyChannel{{Name: "Phone", Type: protocol.ChannelNtfy, Server: ntfy.URL, Topic: "t", Enabled: true, MinSeverity: "critical"}})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go n.Run(ctx)
	h.api.Notify = n

	mac := newSigner(t)
	pr := h.pair(t, mac, "Alex's Mac")
	evs := h.dial("/api/v1/events", pr.AdminToken)
	put := func(rev int, body []byte) {
		t.Helper()
		req, _ := http.NewRequest("PUT", h.srv.URL+"/api/v1/vault", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+pr.AdminToken)
		req.Header.Set("If-Match", strconv.Itoa(rev))
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("put %d: %v %v", rev, err, resp.Status)
		}
		resp.Body.Close()
	}
	macWrap := map[string]any{"kind": "secureEnclave", "keyId": mac.keyID}
	put(0, vaultWithRequests([]map[string]any{macWrap}, nil))
	var ev protocol.VaultChanged
	nextEvent(t, evs, protocol.TypeVaultChanged, &ev)
	if ev.Revision != 1 || ev.Requests != 0 || ev.UpdatedBy == nil || *ev.UpdatedBy != mac.keyID {
		t.Fatalf("event %+v", ev)
	}
	// An iPhone asks: one notification, with its name.
	phone := map[string]any{"keyId": "5e1f00aa11bb22cc33dd44ee55ff6677", "deviceName": "Alex's iPhone", "agreementKey": "x", "signingKey": "y", "signature": "z"}
	put(1, vaultWithRequests([]map[string]any{macWrap}, []map[string]any{phone}))
	nextEvent(t, evs, protocol.TypeVaultChanged, &ev)
	if ev.Revision != 2 || ev.Requests != 1 {
		t.Fatalf("event %+v", ev)
	}
	waitFor := func(want int) {
		t.Helper()
		for i := 0; i < 100; i++ {
			mu.Lock()
			got := len(sent)
			mu.Unlock()
			if got == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("want %d notifications, got %v", want, sent)
	}
	waitFor(1)
	if !strings.Contains(sent[0], "Vault: Alex's iPhone asks for access on lab-hub") || strings.Contains(sent[0], `"agreementKey"`) {
		t.Fatalf("notification %s", sent[0])
	}
	// Saving again with the same request: no second notification. Granted: no open requests.
	put(2, vaultWithRequests([]map[string]any{macWrap}, []map[string]any{phone}))
	put(3, vaultWithRequests([]map[string]any{macWrap, {"kind": "secureEnclave", "keyId": phone["keyId"]}}, []map[string]any{phone}))
	nextEvent(t, evs, protocol.TypeVaultChanged, &ev)
	nextEvent(t, evs, protocol.TypeVaultChanged, &ev)
	if ev.Revision != 4 || ev.Requests != 0 {
		t.Fatalf("event %+v", ev)
	}
	// Turned off: a new request isn't sent.
	off := false
	hs := protocol.DefaultHubSettings()
	hs.VaultRequestNotifications = &off
	if c := h.do("PUT", "/api/v1/settings", adminToken, hs, nil); c != 200 {
		t.Fatalf("settings: %d", c)
	}
	other := map[string]any{"keyId": "99aa", "deviceName": "Other", "agreementKey": "x", "signingKey": "y", "signature": "z"}
	put(4, vaultWithRequests([]map[string]any{macWrap}, []map[string]any{phone, other}))
	nextEvent(t, evs, protocol.TypeVaultChanged, &ev)
	time.Sleep(100 * time.Millisecond)
	waitFor(1)
}

func TestVaultAccessAuditActions(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	for _, c := range []struct {
		body map[string]any
		code int
	}{
		{map[string]any{"action": "removeAccess", "keyId": "5e1f00aa11bb22cc", "deviceName": "Alex's iPhone"}, 204},
		{map[string]any{"action": "changeKey", "generation": 2, "keyId": "5e1f00aa11bb22cc", "deviceName": "Alex's iPhone"}, 204},
		{map[string]any{"action": "changeKey"}, 204},
		{map[string]any{"action": "removeAccess"}, 400},
		{map[string]any{"action": "reveal"}, 400},
		{map[string]any{"action": "removeAccess", "keyId": strings.Repeat("a", 65)}, 400},
	} {
		if got := h.do("POST", "/api/v1/vault/events", adminToken, c.body, nil); got != c.code {
			t.Fatalf("%v: %d", c.body, got)
		}
	}
	entries, err := h.st.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"vault.removeAccess": "vault access removed: Alex's iPhone (admin key 5e1f00aa)",
		"vault.changeKey":    "vault key changed (generation 2) after removing Alex's iPhone (admin key 5e1f00aa)",
	}
	found := 0
	for _, e := range entries {
		if w, ok := want[e.Action]; ok && e.Summary != nil && *e.Summary == w {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("audit %+v", entries)
	}
}

// vaultReq sends a vault request with a device's token; returns the code,
// the decoded file (GET) and the access header.
func (h *harness) vaultReq(method, token string, ifMatch int, body []byte) (int, vaultFileJSON, http.Header) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+"/api/v1/vault", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if method == "PUT" {
		req.Header.Set("If-Match", strconv.Itoa(ifMatch))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var f vaultFileJSON
	if method == "GET" && resp.StatusCode == 200 {
		json.NewDecoder(resp.Body).Decode(&f)
	}
	return resp.StatusCode, f, resp.Header
}

func fullVault(macKey string, extra map[string]any) []byte {
	doc := map[string]any{"format": 1, "vaultId": "v1", "keyGeneration": 1, "updatedAt": "2026-12-21T10:00:00Z",
		"items": []map[string]any{{"id": "pw", "revision": 3, "updatedBy": macKey, "meta": map[string]string{"box": "CIPHERTEXT-META"},
			"secret": map[string]string{"box": "CIPHERTEXT-SECRET"}}},
		"wraps": []map[string]any{{"kind": "secureEnclave", "keyId": macKey, "deviceName": "Alex's Mac", "sealed": map[string]string{"box": "W1"}},
			{"kind": "recovery", "sealed": map[string]string{"box": "W2"}}},
		"futureSecretField": "CIPHERTEXT-FUTURE"}
	for k, v := range extra {
		doc[k] = v
	}
	b, _ := json.Marshal(doc)
	return b
}

// A device without a wrap (removed, or never allowed) gets no items: only
// what it needs to ask for access or open with the recovery key.
func TestVaultRestrictedForDevicesWithoutAccess(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	mac, phone := newSigner(t), newSigner(t)
	prMac := h.pair(t, mac, "Alex's Mac")
	prPhone := h.pair(t, phone, "Alex's iPhone")
	if c, _, _ := h.vaultReq("PUT", prMac.AdminToken, 0, fullVault(mac.keyID, nil)); c != 200 {
		t.Fatalf("create: %d", c)
	}
	// With a wrap: everything.
	c, f, hdr := h.vaultReq("GET", prMac.AdminToken, 0, nil)
	if c != 200 || f.Restricted || hdr.Get("X-Paddock-Vault-Access") != "" || !strings.Contains(string(f.Document), "CIPHERTEXT-SECRET") {
		t.Fatalf("mac: %d %+v", c, f)
	}
	// The static admin token is the hub owner's credential: everything.
	c, f, _ = h.vaultReq("GET", adminToken, 0, nil)
	if c != 200 || f.Restricted || !strings.Contains(string(f.Document), "CIPHERTEXT-SECRET") {
		t.Fatalf("static: %d %+v", c, f)
	}
	// Without a wrap: no items, no unknown fields; wraps, ids and generation kept.
	c, f, hdr = h.vaultReq("GET", prPhone.AdminToken, 0, nil)
	if c != 200 || !f.Restricted || hdr.Get("X-Paddock-Vault-Access") != "none" || f.Revision != 1 {
		t.Fatalf("phone: %d %+v %v", c, f, hdr)
	}
	doc := string(f.Document)
	for _, bad := range []string{"CIPHERTEXT-META", "CIPHERTEXT-SECRET", "CIPHERTEXT-FUTURE"} {
		if strings.Contains(doc, bad) {
			t.Fatalf("restricted document leaks %s: %s", bad, doc)
		}
	}
	for _, want := range []string{`"items":[]`, `"vaultId":"v1"`, `"keyGeneration":1`, `"W2"`, mac.keyID} {
		if !strings.Contains(doc, want) {
			t.Fatalf("restricted document lacks %s: %s", want, doc)
		}
	}

	// It can't change items: its copy (no items) is never applied.
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 1, fullVault(mac.keyID, map[string]any{"items": []any{}})); c != http.StatusForbidden {
		t.Fatalf("dropping items: %d", c)
	}
	// Someone else's wrap and a deletion: neither is applied.
	evil := fullVault("someone-else", map[string]any{"items": []map[string]any{{"id": "pw", "revision": 9, "deleted": true}}})
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 1, evil); c != http.StatusForbidden {
		t.Fatalf("someone else's wrap and a deletion: %d", c)
	}

	// It can ask for access: only its request is applied (items stay).
	req := map[string]any{"keyId": phone.keyID, "deviceName": "Alex's iPhone", "agreementKey": "A", "signingKey": "S", "signature": "G", "requestedAt": "2026-12-21T11:00:00Z"}
	ask := fullVault(mac.keyID, map[string]any{"items": []any{}, "requests": []any{req,
		map[string]any{"keyId": "someone-else", "deviceName": "Fake", "agreementKey": "A", "signingKey": "S", "signature": "G", "requestedAt": "2026-12-21T11:00:00Z"}}})
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 0, ask); c != http.StatusPreconditionFailed {
		t.Fatalf("stale revision: %d", c)
	}
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 1, ask); c != 200 {
		t.Fatalf("request: %d", c)
	}
	_, f, _ = h.vaultReq("GET", prMac.AdminToken, 0, nil)
	doc = string(f.Document)
	if f.Revision != 2 || !strings.Contains(doc, "CIPHERTEXT-SECRET") || !strings.Contains(doc, "CIPHERTEXT-FUTURE") ||
		!strings.Contains(doc, phone.keyID) || strings.Contains(doc, "someone-else") {
		t.Fatalf("after the request: %d %s", f.Revision, doc)
	}

	// Restoring with the recovery key: it adds its own wrap, nothing else.
	wrap := map[string]any{"kind": "secureEnclave", "keyId": phone.keyID, "deviceName": "Alex's iPhone", "sealed": map[string]string{"box": "W3"}}
	own := fullVault(mac.keyID, map[string]any{"items": []any{}, "wraps": []any{wrap, map[string]any{"kind": "recovery", "sealed": map[string]string{"box": "REPLACED"}}}})
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 2, own); c != 200 {
		t.Fatalf("own wrap: %d", c)
	}
	c, f, _ = h.vaultReq("GET", prPhone.AdminToken, 0, nil)
	doc = string(f.Document)
	if c != 200 || f.Restricted || f.Revision != 3 || !strings.Contains(doc, "CIPHERTEXT-SECRET") || !strings.Contains(doc, `"W2"`) ||
		strings.Contains(doc, "REPLACED") || !strings.Contains(doc, `"W3"`) {
		t.Fatalf("after its own wrap: %d %+v", c, f)
	}
	// Now it has access: its writes are ordinary.
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 3, fullVault(mac.keyID, map[string]any{"wraps": []any{wrap}})); c != 200 {
		t.Fatalf("with access: %d", c)
	}
}

func TestVaultNoAccessAuditOncePerHour(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	mac, phone := newSigner(t), newSigner(t)
	prMac := h.pair(t, mac, "Alex's Mac")
	prPhone := h.pair(t, phone, "Alex's iPhone")
	h.vaultReq("PUT", prMac.AdminToken, 0, fullVault(mac.keyID, nil))
	count := func() int {
		au, _ := h.st.ListAudit(context.Background(), 100)
		n := 0
		for _, a := range au {
			if a.Action == "vault.noAccess" {
				n++
				if a.Summary == nil || !strings.Contains(*a.Summary, phone.keyID[:8]) {
					t.Fatalf("summary %v", a.Summary)
				}
			}
		}
		return n
	}
	for i := 0; i < 5; i++ {
		h.vaultReq("GET", prPhone.AdminToken, 0, nil)
	}
	h.vaultReq("PUT", prPhone.AdminToken, 1, fullVault(mac.keyID, nil))
	if n := count(); n != 1 {
		t.Fatalf("audited %d times", n)
	}
	h.clock.Advance(61 * time.Minute)
	h.vaultReq("GET", prPhone.AdminToken, 0, nil)
	if n := count(); n != 2 {
		t.Fatalf("after an hour: %d", n)
	}
	h.vaultReq("GET", prMac.AdminToken, 0, nil)
	if n := count(); n != 2 {
		t.Fatal("a device with access isn't audited")
	}
}

// A device whose access was removed may have kept the vault key: it can't
// put its own wrap back (only ask), until a device with access allows it.
func TestVaultRemovedDeviceCantReAddItsWrap(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	mac, phone := newSigner(t), newSigner(t)
	prMac := h.pair(t, mac, "Alex's Mac")
	prPhone := h.pair(t, phone, "Alex's iPhone")
	phoneWrap := map[string]any{"kind": "secureEnclave", "keyId": phone.keyID, "deviceName": "Alex's iPhone", "sealed": map[string]string{"box": "WP"}}
	macWrap := map[string]any{"kind": "secureEnclave", "keyId": mac.keyID, "deviceName": "Alex's Mac", "sealed": map[string]string{"box": "WM"}}
	h.vaultReq("PUT", prMac.AdminToken, 0, fullVault(mac.keyID, map[string]any{"wraps": []any{macWrap, phoneWrap}}))
	if _, f, _ := h.vaultReq("GET", prPhone.AdminToken, 0, nil); f.Restricted {
		t.Fatal("the phone has access")
	}
	// Removed on the Mac.
	h.vaultReq("PUT", prMac.AdminToken, 1, fullVault(mac.keyID, map[string]any{"wraps": []any{macWrap}}))
	if _, f, _ := h.vaultReq("GET", prPhone.AdminToken, 0, nil); !f.Restricted || strings.Contains(string(f.Document), "CIPHERTEXT") {
		t.Fatal("the removed phone still reads items")
	}
	// Putting its wrap back: refused.
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 2, fullVault(mac.keyID, map[string]any{"wraps": []any{macWrap, phoneWrap}})); c != http.StatusForbidden {
		t.Fatalf("re-adding its wrap: %d", c)
	}
	// Asking is fine; the Mac allows it; the phone reads again.
	req := map[string]any{"keyId": phone.keyID, "deviceName": "Alex's iPhone", "agreementKey": "A", "signingKey": "S", "signature": "G", "requestedAt": "2026-12-21T11:00:00Z"}
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 2, fullVault(mac.keyID, map[string]any{"requests": []any{req}, "wraps": []any{macWrap, phoneWrap}})); c != 200 {
		t.Fatalf("request: %d", c)
	}
	if _, f, _ := h.vaultReq("GET", prPhone.AdminToken, 0, nil); !f.Restricted || strings.Contains(string(f.Document), `"WP"`) {
		t.Fatal("the request carried its wrap in")
	}
	h.vaultReq("PUT", prMac.AdminToken, 3, fullVault(mac.keyID, map[string]any{"wraps": []any{macWrap, phoneWrap}}))
	if _, f, _ := h.vaultReq("GET", prPhone.AdminToken, 0, nil); f.Restricted {
		t.Fatal("allowed again, still restricted")
	}
	// The stored list isn't sent to anyone.
	if _, f, _ := h.vaultReq("GET", adminToken, 0, nil); f.RemovedKeys != nil {
		t.Fatal("removedKeys sent")
	}
}
