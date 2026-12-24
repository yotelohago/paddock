package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestNotifySettingsNeverReturnSecrets(t *testing.T) {
	h := newHarness(t)
	if code := h.do("GET", "/api/v1/notify", adminToken, nil, nil); code != 404 {
		t.Fatalf("without the service: %d", code)
	}
	n, err := notify.New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	n.AllowLocal = func() bool { return true } // test servers are on loopback
	h.api.Notify = n
	key := "aaaaaaaaaabbbbbbbbbbcccccccccc" // secret-scan:allow (fake 30-character key)
	in := protocol.NotifySettings{Channels: []protocol.NotifyChannel{{Name: "Phone", Type: protocol.ChannelPushover, Enabled: true,
		MinSeverity: "critical", Token: key, UserKey: key}}}
	var out protocol.NotifySettings
	if code := h.do("PUT", "/api/v1/notify", adminToken, in, &out); code != 200 {
		t.Fatalf("put %d", code)
	}
	if len(out.Channels) != 1 || out.Channels[0].Token != "" || len(out.Channels[0].SecretsSet) != 2 || !out.Available {
		t.Fatalf("%+v", out)
	}
	var got protocol.NotifySettings
	h.do("GET", "/api/v1/notify", adminToken, nil, &got)
	if got.Channels[0].Token != "" || got.Channels[0].UserKey != "" {
		t.Fatal("GET returned a secret")
	}
	if code := h.do("PUT", "/api/v1/notify", "", in, nil); code != 401 {
		t.Fatalf("no admin token: %d", code)
	}
	bad := protocol.NotifySettings{Channels: []protocol.NotifyChannel{{Name: "x", Type: "sms", MinSeverity: "warning"}}}
	if code := h.do("PUT", "/api/v1/notify", adminToken, bad, nil); code != 400 {
		t.Fatalf("bad channel: %d", code)
	}
	var res protocol.NotifyTestResult
	h.do("POST", "/api/v1/notify/test", adminToken, protocol.NotifyTestRequest{ID: "ch_missing"}, &res)
	if res.OK || res.Error == nil {
		t.Fatalf("test of a missing channel: %+v", res)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	found := false
	for _, a := range audit {
		if a.Summary != nil && strings.Contains(*a.Summary, key) {
			t.Fatal("audit holds a secret")
		}
		if a.Action == "notify.settings" && a.Summary != nil && strings.Contains(*a.Summary, "Phone (pushover, on)") {
			found = true
		}
	}
	if !found {
		t.Fatal("no notify.settings audit entry")
	}
}

// Letting notifications reach the local network is an owner's decision:
// an admin can change other settings but not that one.
func TestNotifyLocalNetworkIsAnOwnersSetting(t *testing.T) {
	h := newHarness(t)
	owner, adm := newSigner(t), newSigner(t)
	prOwner, prAdm := h.pair(t, owner, "Alex's Mac"), h.pair(t, adm, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{adm, protocol.RoleAdmin})
	var cur protocol.HubSettings
	h.do("GET", "/api/v1/settings", prAdm.AdminToken, nil, &cur)
	on := cur
	on.NotifyLocalNetwork = true
	if c := h.do("PUT", "/api/v1/settings", prAdm.AdminToken, on, nil); c != http.StatusForbidden {
		t.Fatalf("admin turns it on: %d", c)
	}
	other := cur
	other.AuditRetentionDays = 30
	if c := h.do("PUT", "/api/v1/settings", prAdm.AdminToken, other, nil); c != http.StatusOK {
		t.Fatalf("admin changes another setting: %d", c)
	}
	on.AuditRetentionDays = 30
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, on, nil); c != http.StatusOK {
		t.Fatalf("owner turns it on: %d", c)
	}
	// The admin can save other settings while it stays on, but not turn it off.
	on.AuditRetentionDays = 60
	if c := h.do("PUT", "/api/v1/settings", prAdm.AdminToken, on, nil); c != http.StatusOK {
		t.Fatalf("admin saves with it on: %d", c)
	}
	on.NotifyLocalNetwork = false
	if c := h.do("PUT", "/api/v1/settings", prAdm.AdminToken, on, nil); c != http.StatusForbidden {
		t.Fatalf("admin turns it off: %d", c)
	}
}
