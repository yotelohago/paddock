package api

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A device without access may add its own wrap only on the recovery-key
// restore path: the restricted document it was given plus its own wrap.
// Anything else in the save (a wrap dropped, items, another generation)
// means its wrap isn't applied, so it can't then make full saves.
func TestVaultSelfAddedWrapOnlyOnTheRestorePath(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	mac, phone, reader := newSigner(t), newSigner(t), newSigner(t)
	prMac, prPhone, prReader := h.pair(t, mac, "Alex's Mac"), h.pair(t, phone, "Alex's iPhone"), h.pair(t, reader, "Alex's iPad")
	h.approve(t, mac, prMac.AdminToken, member{mac, ""}, member{phone, protocol.RoleAdmin}, member{reader, protocol.RoleVaultReader})
	macWrap := map[string]any{"kind": "secureEnclave", "keyId": mac.keyID, "deviceName": "Alex's Mac", "sealed": map[string]string{"box": "W1"}}
	recovery := map[string]any{"kind": "recovery", "sealed": map[string]string{"box": "W2"}}
	if c, _, _ := h.vaultReq("PUT", prMac.AdminToken, 0, fullVault(mac.keyID, nil)); c != 200 {
		t.Fatal("create")
	}
	phoneWrap := map[string]any{"kind": "secureEnclave", "keyId": phone.keyID, "deviceName": "Alex's iPhone", "sealed": map[string]string{"box": "WP"}}
	for name, body := range map[string][]byte{
		"the Mac's wrap dropped":    fullVault(mac.keyID, map[string]any{"items": []any{}, "wraps": []any{phoneWrap, recovery}}),
		"the recovery wrap dropped": fullVault(mac.keyID, map[string]any{"items": []any{}, "wraps": []any{macWrap, phoneWrap}}),
		"items of its own":          fullVault(mac.keyID, map[string]any{"items": []any{map[string]any{"id": "x", "revision": 1}}, "wraps": []any{macWrap, phoneWrap, recovery}}),
		"another key generation":    fullVault(mac.keyID, map[string]any{"items": []any{}, "keyGeneration": 2, "wraps": []any{macWrap, phoneWrap, recovery}}),
		"two wraps of its own":      fullVault(mac.keyID, map[string]any{"items": []any{}, "wraps": []any{macWrap, phoneWrap, phoneWrap, recovery}}),
	} {
		if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 1, body); c != http.StatusForbidden {
			t.Fatalf("%s: %d, want 403", name, c)
		}
		if _, f, _ := h.vaultReq("GET", prPhone.AdminToken, 0, nil); !f.Restricted {
			t.Fatalf("%s: the phone got access", name)
		}
	}
	// A vault reader (reads, can't write) restores: allowed.
	readerWrap := map[string]any{"kind": "secureEnclave", "keyId": reader.keyID, "deviceName": "Alex's iPad", "sealed": map[string]string{"box": "WR"}}
	if c, _, _ := h.vaultReq("PUT", prReader.AdminToken, 1, fullVault(mac.keyID, map[string]any{"items": []any{}, "wraps": []any{macWrap, recovery, readerWrap}})); c != 200 {
		t.Fatalf("a vault reader's restore: %d", c)
	}
	if _, f, _ := h.vaultReq("GET", prReader.AdminToken, 0, nil); f.Restricted || !strings.Contains(string(f.Document), "CIPHERTEXT-SECRET") {
		t.Fatal("the vault reader has no access after restoring")
	}
	// The phone, the same way: allowed.
	if c, _, _ := h.vaultReq("PUT", prPhone.AdminToken, 2, fullVault(mac.keyID, map[string]any{"items": []any{}, "wraps": []any{macWrap, recovery, readerWrap, phoneWrap}})); c != 200 {
		t.Fatalf("the phone's restore: %d", c)
	}
}

// The hub keeps earlier revisions: an owner can see them and roll back a
// destructive save. Nobody else can.
func TestVaultHistoryAndRollback(t *testing.T) {
	h := newHarness(t)
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	owner, adm := newSigner(t), newSigner(t)
	prOwner, prAdm := h.pair(t, owner, "Alex's Mac"), h.pair(t, adm, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{adm, protocol.RoleAdmin})
	ownerWrap := map[string]any{"kind": "secureEnclave", "keyId": owner.keyID, "sealed": map[string]string{"box": "W1"}}
	admWrap := map[string]any{"kind": "secureEnclave", "keyId": adm.keyID, "sealed": map[string]string{"box": "WA"}}
	recovery := map[string]any{"kind": "recovery", "sealed": map[string]string{"box": "W2"}}
	if c, _, _ := h.vaultReq("PUT", prOwner.AdminToken, 0, fullVault(owner.keyID, map[string]any{"wraps": []any{ownerWrap, admWrap, recovery}})); c != 200 {
		t.Fatal("create")
	}
	// A destructive save: no items, only its own wrap.
	if c, _, _ := h.vaultReq("PUT", prAdm.AdminToken, 1, fullVault(owner.keyID, map[string]any{"items": []any{}, "wraps": []any{admWrap}})); c != 200 {
		t.Fatal("wipe")
	}
	if c := h.do("GET", "/api/v1/vault/history", prAdm.AdminToken, nil, nil); c != http.StatusForbidden {
		t.Fatalf("history for an admin: %d", c)
	}
	var hist protocol.VaultHistory
	if c := h.do("GET", "/api/v1/vault/history", prOwner.AdminToken, nil, &hist); c != 200 || hist.Revision != 2 || len(hist.Revisions) != 1 {
		t.Fatalf("history: %d %+v", c, hist)
	}
	if r := hist.Revisions[0]; r.Revision != 1 || r.Items != 1 || r.Wraps != 3 || r.SavedBy == nil || *r.SavedBy != owner.keyID {
		t.Fatalf("revision 1: %+v", r)
	}
	rollback := func(token string, ifMatch, rev int) int {
		req, _ := http.NewRequest("POST", h.srv.URL+"/api/v1/vault/rollback", strings.NewReader(`{"revision":`+strconv.Itoa(rev)+`}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("If-Match", strconv.Itoa(ifMatch))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := rollback(prAdm.AdminToken, 2, 1); c != http.StatusForbidden {
		t.Fatalf("rollback by an admin: %d", c)
	}
	if c := rollback(prOwner.AdminToken, 1, 1); c != http.StatusPreconditionFailed {
		t.Fatalf("stale rollback: %d", c)
	}
	if c := rollback(prOwner.AdminToken, 2, 7); c != http.StatusNotFound {
		t.Fatalf("unknown revision: %d", c)
	}
	if c := rollback(prOwner.AdminToken, 2, 1); c != 200 {
		t.Fatalf("rollback: %d", c)
	}
	_, f, _ := h.vaultReq("GET", prOwner.AdminToken, 0, nil)
	if f.Revision != 3 || !strings.Contains(string(f.Document), "CIPHERTEXT-SECRET") || !strings.Contains(string(f.Document), `"W2"`) {
		t.Fatalf("after the rollback: %+v", f)
	}
	// The rollback itself can be undone: revision 2 is kept now.
	if c := h.do("GET", "/api/v1/vault/history", prOwner.AdminToken, nil, &hist); c != 200 || len(hist.Revisions) != 2 || hist.Revisions[0].Revision != 2 {
		t.Fatalf("history after the rollback: %+v", hist)
	}
	// At most vaultHistoryKeep revisions are kept.
	for i := 0; i < vaultHistoryKeep+3; i++ {
		if c, _, _ := h.vaultReq("PUT", prOwner.AdminToken, 3+i, fullVault(owner.keyID, map[string]any{"wraps": []any{ownerWrap, admWrap, recovery}})); c != 200 {
			t.Fatalf("save %d: %d", i, c)
		}
	}
	h.do("GET", "/api/v1/vault/history", prOwner.AdminToken, nil, &hist)
	if len(hist.Revisions) != vaultHistoryKeep || hist.Revisions[0].Revision != hist.Revision-1 {
		t.Fatalf("kept %d revisions, newest %d (current %d)", len(hist.Revisions), hist.Revisions[0].Revision, hist.Revision)
	}
}
