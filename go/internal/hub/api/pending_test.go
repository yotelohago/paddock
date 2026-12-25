package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A pending admin token (paired, not approved) gets 403 on every admin
// route, read from the route registrations themselves so a new route can't
// slip through. Only the waiting routes are open to it: its own status
// (GET /api/v1/hub), declining itself, and the events stream.
func TestPendingTokenRefusedEverywhere(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	// s.machine and s.perm wrap s.admin (access.go).
	route := regexp.MustCompile(`mux\.Handle\("([A-Z]+) ([^"]+)", s\.(admin|waiting|machine|perm)\(`)
	var admin, waiting []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(src), -1) {
			r := m[1] + " " + m[2]
			if m[3] == "waiting" {
				waiting = append(waiting, r)
			} else {
				admin = append(admin, r)
			}
		}
	}
	if len(admin) < 50 {
		t.Fatalf("found only %d admin routes: did the registrations change shape?", len(admin))
	}
	wantWaiting := map[string]bool{"GET /api/v1/hub": true, "GET /api/v1/events": true, "POST /api/v1/admin-devices/{keyId}/decline": true}
	for _, r := range waiting {
		if !wantWaiting[r] {
			t.Errorf("%s is open to devices waiting for approval", r)
		}
	}
	if len(waiting) != len(wantWaiting) {
		t.Errorf("waiting routes: %v", waiting)
	}

	h := newHarness(t)
	owner, pending, other := newSigner(t), newSigner(t), newSigner(t)
	h.pair(t, owner, "Alex's Mac")
	prPending := h.pair(t, pending, "Alex's iPhone")
	h.pair(t, other, "Lab Mac")
	param := regexp.MustCompile(`\{[^}]+\}`)
	for _, r := range admin {
		method, path, _ := strings.Cut(r, " ")
		path = param.ReplaceAllString(path, "x")
		if c := h.do(method, path, prPending.AdminToken, map[string]any{}, nil); c != 403 {
			t.Errorf("pending token: %s %s: %d, want 403", method, path, c)
		}
	}
	// Declining: only itself, never another device.
	if c := h.do("POST", "/api/v1/admin-devices/"+other.keyID+"/decline", prPending.AdminToken, nil, nil); c != 403 {
		t.Errorf("pending device declines another: %d", c)
	}
	var info map[string]any
	if c := h.do("GET", "/api/v1/hub", prPending.AdminToken, nil, &info); c != 200 || info["status"] != protocol.DevicePending {
		t.Errorf("own status: %d %v", c, info)
	}
	if c := h.do("POST", "/api/v1/admin-devices/"+pending.keyID+"/decline", prPending.AdminToken, nil, nil); c != 200 {
		t.Errorf("pending device declines itself: %d", c)
	}
}
