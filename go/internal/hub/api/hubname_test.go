package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func named(s string) *string { return &s }

// The hub's name (SPEC §9) lives in hub settings: cleaned and limited by
// the hub, kept when an older app saves settings without it, cleared by "",
// announced to every approved device and audited.
func TestHubName(t *testing.T) {
	h := newHarness(t)
	owner, viewer := newSigner(t), newSigner(t)
	prOwner, prViewer := h.pair(t, owner, "Alex's Mac"), h.pair(t, viewer, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleViewer})

	var info protocol.HubInfo
	if c := h.do("GET", "/api/v1/hub", prViewer.AdminToken, nil, &info); c != 200 || info.Name == nil || *info.Name != "" {
		t.Fatalf("a hub without a name says so: %d %v", c, info.Name)
	}
	var cur protocol.HubSettings
	if h.do("GET", "/api/v1/settings", prOwner.AdminToken, nil, &cur); cur.Name == nil || *cur.Name != "" {
		t.Fatalf("GET settings sends the name even when empty: %v", cur.Name)
	}

	// Every approved device hears of it, whatever its role.
	evs := h.dial("/api/v1/events", prViewer.AdminToken)
	defer evs.CloseNow()

	put := cur
	put.Name = named("  Home\nLab\t\u00a0")
	var saved protocol.HubSettings
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, put, &saved); c != 200 || saved.HubName() != "Home Lab" {
		t.Fatalf("rename: %d %q", c, saved.HubName())
	}
	var ev protocol.HubChanged
	nextEvent(t, evs, protocol.TypeHubChanged, &ev)
	if ev.Name != "Home Lab" {
		t.Fatalf("event: %+v", ev)
	}
	if h.do("GET", "/api/v1/hub", prViewer.AdminToken, nil, &info); info.Name == nil || *info.Name != "Home Lab" {
		t.Fatalf("GET /api/v1/hub: %v", info.Name)
	}

	// An app that predates the name saves settings without it: kept.
	var old map[string]any
	h.do("GET", "/api/v1/settings", prOwner.AdminToken, nil, &old)
	delete(old, "name")
	old["auditRetentionDays"] = 30
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, old, &saved); c != 200 || saved.HubName() != "Home Lab" || saved.AuditRetentionDays != 30 {
		t.Fatalf("a save without the name: %d %q", c, saved.HubName())
	}

	// Too long is refused; 64 characters (code points, not bytes) are fine.
	put = saved
	put.Name = named(strings.Repeat("é", protocol.HubNameMaxLength+1))
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, put, nil); c != 400 {
		t.Fatalf("65 characters: %d", c)
	}
	put.Name = named(strings.Repeat("🐎", protocol.HubNameMaxLength))
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, put, &saved); c != 200 {
		t.Fatalf("64 characters: %d", c)
	}
	nextEvent(t, evs, protocol.TypeHubChanged, &ev)

	// Only with hub.settings: a viewer can't.
	put.Name = named("Mine")
	if c := h.do("PUT", "/api/v1/settings", prViewer.AdminToken, put, nil); c != http.StatusForbidden {
		t.Fatalf("viewer renames: %d", c)
	}

	// "" clears it, and every device goes back to its own name.
	put.Name = named(" \n ")
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, put, &saved); c != 200 || saved.Name == nil || *saved.Name != "" {
		t.Fatalf("clear: %d %v", c, saved.Name)
	}
	nextEvent(t, evs, protocol.TypeHubChanged, &ev)
	if ev.Name != "" {
		t.Fatalf("cleared event: %+v", ev)
	}
	if s := h.api.Settings.Get(); s.Name != nil {
		t.Fatalf("an empty name isn't stored: %v", *s.Name)
	}

	// Audited with the old and new name.
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit?limit=20", prOwner.AdminToken, nil, &audit)
	want := []string{"named the hub “Home Lab”", "renamed the hub “Home Lab” to “" + strings.Repeat("🐎", 64) + "”", "removed the hub's name “" + strings.Repeat("🐎", 64) + "”"}
	var got []string
	for _, a := range audit {
		if a.Action == "settings.update" && a.Summary != nil {
			got = append([]string{*a.Summary}, got...)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit:\n got %q\nwant %q", got, want)
	}
}

// A device waiting for approval learns nothing about the hub (SPEC §34.2):
// not its name, and no hub.changed.
func TestHubNameNotForWaitingDevices(t *testing.T) {
	h := newHarness(t)
	owner, waiting := newSigner(t), newSigner(t)
	prOwner := h.pair(t, owner, "Alex's Mac")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""})
	prWaiting := h.pair(t, waiting, "Sam's Pixel")
	var cur protocol.HubSettings
	h.do("GET", "/api/v1/settings", prOwner.AdminToken, nil, &cur)
	cur.Name = named("Home Lab")
	if c := h.do("PUT", "/api/v1/settings", prOwner.AdminToken, cur, nil); c != 200 {
		t.Fatalf("rename: %d", c)
	}
	var info map[string]any
	if c := h.do("GET", "/api/v1/hub", prWaiting.AdminToken, nil, &info); c != 200 || info["status"] != protocol.DevicePending {
		t.Fatalf("waiting: %d %v", c, info)
	}
	if _, ok := info["name"]; ok {
		t.Fatalf("a waiting device gets the name: %v", info)
	}

	evs := h.dial("/api/v1/events", prWaiting.AdminToken)
	defer evs.CloseNow()
	time.Sleep(50 * time.Millisecond) // subscribed
	cur.Name = named("Lab")
	h.do("PUT", "/api/v1/settings", prOwner.AdminToken, cur, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	for {
		_, b, err := evs.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) != -1 || ctx.Err() != nil {
				return // nothing arrived
			}
			t.Fatal(err)
		}
		var env protocol.Envelope
		json.Unmarshal(b, &env)
		if env.Type == protocol.TypeHubChanged {
			t.Fatal("a waiting device got hub.changed")
		}
	}
}
