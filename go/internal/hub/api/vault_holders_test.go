package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// holder is a device-list entry as the hub sees it: opaque but for keyId,
// revision and removed.
func holder(keyID string, rev int, removed bool, box string) map[string]any {
	e := map[string]any{"keyId": keyID, "revision": rev, "updatedAt": "2026-12-23T10:00:00Z", "updatedBy": keyID,
		"sealed": map[string]string{"box": box}, "sig": "SIG-" + box}
	if removed {
		e["removed"] = true
	}
	return e
}

// storedHolders: the stored device list, keyId -> "revision/removed/box".
func (h *harness) storedHolders(token string) map[string]string {
	h.t.Helper()
	_, f, _ := h.vaultReq("GET", token, 0, nil)
	var doc struct {
		Holders []struct {
			KeyID    string            `json:"keyId"`
			Revision int               `json:"revision"`
			Removed  bool              `json:"removed"`
			Sealed   map[string]string `json:"sealed"`
		} `json:"holders"`
	}
	json.Unmarshal(f.Document, &doc)
	out := map[string]string{}
	for _, e := range doc.Holders {
		out[e.KeyID] = strings.Join([]string{itoa(e.Revision), map[bool]string{true: "removed", false: "active"}[e.Removed], e.Sealed["box"]}, "/")
	}
	return out
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

type vaultSetup struct {
	h                    *harness
	mac, phone, reader   *testSigner
	macTok, phoneTok     string
	readerTok            string
	macWrap, recovery    map[string]any
	phoneWrap, readerWrp map[string]any
}

// A vault created by the Mac (an owner) with itself in the device list; the
// phone (admin) and the iPad (vault reader) have no access yet.
func newVaultSetup(t *testing.T) *vaultSetup {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	v := &vaultSetup{h: h, mac: newSigner(t), phone: newSigner(t), reader: newSigner(t)}
	v.macTok = h.pair(t, v.mac, "Alex's Mac").AdminToken
	v.phoneTok = h.pair(t, v.phone, "Alex's iPhone").AdminToken
	v.readerTok = h.pair(t, v.reader, "Alex's iPad").AdminToken
	h.approve(t, v.mac, v.macTok, member{v.mac, ""}, member{v.phone, protocol.RoleAdmin}, member{v.reader, protocol.RoleVaultReader})
	v.macWrap = map[string]any{"kind": "secureEnclave", "keyId": v.mac.keyID, "deviceName": "Alex's Mac", "sealed": map[string]string{"box": "W1"}}
	v.recovery = map[string]any{"kind": "recovery", "sealed": map[string]string{"box": "W2"}}
	v.phoneWrap = map[string]any{"kind": "secureEnclave", "keyId": v.phone.keyID, "deviceName": "Alex's iPhone", "sealed": map[string]string{"box": "WP"}}
	v.readerWrp = map[string]any{"kind": "secureEnclave", "keyId": v.reader.keyID, "deviceName": "Alex's iPad", "sealed": map[string]string{"box": "WR"}}
	if c, _, _ := h.vaultReq("PUT", v.macTok, 0, fullVault(v.mac.keyID, map[string]any{"holders": []any{holder(v.mac.keyID, 1, false, "H-MAC")}})); c != 200 {
		t.Fatal("create")
	}
	return v
}

// A device without access gets the device list with the restricted copy.
func TestVaultRestrictedDocumentHasTheDeviceList(t *testing.T) {
	v := newVaultSetup(t)
	_, f, _ := v.h.vaultReq("GET", v.phoneTok, 0, nil)
	if !f.Restricted || !strings.Contains(string(f.Document), `"holders"`) || !strings.Contains(string(f.Document), "H-MAC") ||
		strings.Contains(string(f.Document), "CIPHERTEXT-SECRET") {
		t.Fatalf("restricted: %s", f.Document)
	}
}

// Restoring with the recovery key, a device lists itself with its own wrap;
// it can't change anyone else's entry, and a request alone lists nobody.
func TestVaultRestoreListsTheDeviceItself(t *testing.T) {
	v := newVaultSetup(t)
	h := v.h
	// A request alone (no wrap): its entry isn't applied.
	req := map[string]any{"keyId": v.phone.keyID, "deviceName": "Alex's iPhone", "agreementKey": "AK", "requestedAt": 1, "signature": "S"}
	body := fullVault(v.mac.keyID, map[string]any{"items": []any{}, "wraps": []any{v.macWrap, v.recovery}, "requests": []any{req},
		"holders": []any{holder(v.mac.keyID, 1, false, "H-MAC"), holder(v.phone.keyID, 1, false, "H-PHONE")}})
	if c, _, _ := h.vaultReq("PUT", v.phoneTok, 1, body); c != 200 {
		t.Fatalf("request: %d", c)
	}
	if got := h.storedHolders(v.macTok); len(got) != 1 {
		t.Fatalf("a request listed the device: %v", got)
	}
	// The restore: its wrap and its entry; the Mac's entry changed and a
	// made-up one are not applied.
	body = fullVault(v.mac.keyID, map[string]any{"items": []any{}, "wraps": []any{v.macWrap, v.recovery, v.phoneWrap}, "requests": []any{req},
		"holders": []any{holder(v.mac.keyID, 7, true, "H-MAC-FORGED"), holder("someone-else", 1, false, "H-X"), holder(v.phone.keyID, 1, false, "H-PHONE")}})
	if c, _, _ := h.vaultReq("PUT", v.phoneTok, 2, body); c != 200 {
		t.Fatalf("restore: %d", c)
	}
	got := h.storedHolders(v.macTok)
	if got[v.mac.keyID] != "1/active/H-MAC" || got[v.phone.keyID] != "1/active/H-PHONE" || len(got) != 2 {
		t.Fatalf("holders after the restore: %v", got)
	}
	if _, f, _ := h.vaultReq("GET", v.phoneTok, 0, nil); f.Restricted {
		t.Fatal("no access after the restore")
	}
}

// A device that reads but can't write lists itself (its wrap stays) and
// records giving up its access; only a newer entry of its own is taken,
// nothing else of its copy.
func TestVaultReadOnlyDeviceKeepsItsOwnEntry(t *testing.T) {
	v := newVaultSetup(t)
	h := v.h
	// The Mac allows the iPad (a full save with its wrap, not listed yet).
	wraps := []any{v.macWrap, v.recovery, v.readerWrp}
	if c, _, _ := h.vaultReq("PUT", v.macTok, 1, fullVault(v.mac.keyID, map[string]any{"wraps": wraps, "holders": []any{holder(v.mac.keyID, 1, false, "H-MAC")}})); c != 200 {
		t.Fatal("allow")
	}
	tampered := []any{map[string]any{"id": "pw", "revision": 9, "deleted": true}}
	listing := fullVault(v.mac.keyID, map[string]any{"items": tampered, "wraps": wraps,
		"holders": []any{holder(v.mac.keyID, 9, true, "H-MAC-FORGED"), holder(v.reader.keyID, 1, false, "H-IPAD")}})
	if c, _, _ := h.vaultReq("PUT", v.readerTok, 2, listing); c != 200 {
		t.Fatalf("listing itself: %d", c)
	}
	got := h.storedHolders(v.macTok)
	if got[v.mac.keyID] != "1/active/H-MAC" || got[v.reader.keyID] != "1/active/H-IPAD" {
		t.Fatalf("holders: %v", got)
	}
	if _, f, _ := h.vaultReq("GET", v.macTok, 0, nil); !strings.Contains(string(f.Document), "CIPHERTEXT-SECRET") || strings.Contains(string(f.Document), `"deleted"`) {
		t.Fatalf("items changed: %s", f.Document)
	}
	// The same revision again: nothing to apply, refused.
	if c, _, _ := h.vaultReq("PUT", v.readerTok, 3, listing); c != http.StatusForbidden {
		t.Fatalf("same entry again: %d", c)
	}
	// Giving up its access with an active entry: the wrap goes, the entry isn't taken.
	noWrap := []any{v.macWrap, v.recovery}
	if c, _, _ := h.vaultReq("PUT", v.readerTok, 3, fullVault(v.mac.keyID, map[string]any{"wraps": noWrap,
		"holders": []any{holder(v.reader.keyID, 2, false, "H-IPAD-2")}})); c != 200 {
		t.Fatalf("leave: %d", c)
	}
	if got := h.storedHolders(v.macTok); got[v.reader.keyID] != "1/active/H-IPAD" {
		t.Fatalf("an active entry came with leaving: %v", got)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit?limit=5", adminToken, nil, &audit)
	var actions []string
	for _, e := range audit {
		actions = append(actions, e.Action)
	}
	// Newest first: leaving, the refused repeat, listing itself.
	if got := strings.Join(actions, ","); !strings.HasPrefix(got, "vault.removeOwnAccess,vault.noAccess,vault.listOwnAccess") {
		t.Fatalf("audit: %s", got)
	}
}

// Giving up its access, a device records its own removal in the list.
func TestVaultRemoveOwnWrapTakesItsRemovalEntry(t *testing.T) {
	v := newVaultSetup(t)
	h := v.h
	wraps := []any{v.macWrap, v.recovery, v.readerWrp}
	if c, _, _ := h.vaultReq("PUT", v.macTok, 1, fullVault(v.mac.keyID, map[string]any{"wraps": wraps,
		"holders": []any{holder(v.mac.keyID, 1, false, "H-MAC"), holder(v.reader.keyID, 1, false, "H-IPAD")}})); c != 200 {
		t.Fatal("allow")
	}
	if c, _, _ := h.vaultReq("PUT", v.readerTok, 2, fullVault(v.mac.keyID, map[string]any{"wraps": []any{v.macWrap, v.recovery},
		"holders": []any{holder(v.mac.keyID, 5, true, "H-MAC-FORGED"), holder(v.reader.keyID, 2, true, "H-IPAD-GONE")}})); c != 200 {
		t.Fatalf("leave: %d", c)
	}
	got := h.storedHolders(v.macTok)
	if got[v.reader.keyID] != "2/removed/H-IPAD-GONE" || got[v.mac.keyID] != "1/active/H-MAC" {
		t.Fatalf("holders: %v", got)
	}
	if _, f, _ := h.vaultReq("GET", v.readerTok, 0, nil); !f.Restricted {
		t.Fatal("the iPad still has access")
	}
}

// No save or rollback goes back to a key from before a key change.
func TestVaultRefusesAnOlderKeyGeneration(t *testing.T) {
	v := newVaultSetup(t) // generation 1, revision 1
	h := v.h
	if c, _, _ := h.vaultReq("PUT", v.macTok, 1, fullVault(v.mac.keyID, map[string]any{"keyGeneration": 2})); c != 200 {
		t.Fatal("key change")
	}
	for name, body := range map[string][]byte{
		"generation 1":               fullVault(v.mac.keyID, nil),
		"no generation (an old app)": fullVault(v.mac.keyID, map[string]any{"keyGeneration": nil}),
	} {
		req, _ := http.NewRequest("PUT", h.srv.URL+"/api/v1/vault", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+v.macTok)
		req.Header.Set("If-Match", "2")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var e struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&e)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || !strings.Contains(e.Error, "key change") {
			t.Fatalf("%s: %d %q", name, resp.StatusCode, e.Error)
		}
	}
	// A device without access with a copy from before the change: refused too.
	req := map[string]any{"keyId": v.phone.keyID, "agreementKey": "AK", "requestedAt": 1, "signature": "S"}
	if c, _, _ := h.vaultReq("PUT", v.phoneTok, 2, fullVault(v.mac.keyID, map[string]any{"items": []any{}, "requests": []any{req}})); c != http.StatusConflict {
		t.Fatalf("an old restricted copy: %d", c)
	}
	if _, f, _ := h.vaultReq("GET", v.macTok, 0, nil); f.Revision != 2 || keyGeneration(f.Document) != 2 {
		t.Fatalf("stored: %d %d", f.Revision, keyGeneration(f.Document))
	}
	// Rolling back to revision 1 (generation 1): refused.
	req2, _ := http.NewRequest("POST", h.srv.URL+"/api/v1/vault/rollback", strings.NewReader(`{"revision":1}`))
	req2.Header.Set("Authorization", "Bearer "+v.macTok)
	req2.Header.Set("If-Match", "2")
	resp, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("rollback to an older generation: %d", resp.StatusCode)
	}
}

// A full save from an app from before the device list keeps the stored list
// in the same key generation; a key change drops it (its entries no longer
// open); a save with a list replaces it.
func TestVaultSaveWithoutHoldersKeepsTheStoredList(t *testing.T) {
	v := newVaultSetup(t)
	h := v.h
	if c, _, _ := h.vaultReq("PUT", v.macTok, 1, fullVault(v.mac.keyID, nil)); c != 200 {
		t.Fatal("old app save")
	}
	if got := h.storedHolders(v.macTok); got[v.mac.keyID] != "1/active/H-MAC" {
		t.Fatalf("an old app's save dropped the list: %v", got)
	}
	if c, _, _ := h.vaultReq("PUT", v.macTok, 2, fullVault(v.mac.keyID, map[string]any{"holders": nil})); c != 200 {
		t.Fatal("null holders")
	}
	if got := h.storedHolders(v.macTok); len(got) != 1 {
		t.Fatalf("null holders dropped the list: %v", got)
	}
	if c, _, _ := h.vaultReq("PUT", v.macTok, 3, fullVault(v.mac.keyID, map[string]any{"holders": []any{holder(v.mac.keyID, 2, false, "H-MAC-2")}})); c != 200 {
		t.Fatal("new list")
	}
	if got := h.storedHolders(v.macTok); got[v.mac.keyID] != "2/active/H-MAC-2" {
		t.Fatalf("a save with a list: %v", got)
	}
	if c, _, _ := h.vaultReq("PUT", v.macTok, 4, fullVault(v.mac.keyID, map[string]any{"keyGeneration": 2})); c != 200 {
		t.Fatal("key change by an old app")
	}
	if got := h.storedHolders(v.macTok); len(got) != 0 {
		t.Fatalf("the list survived a key change: %v", got)
	}
}
