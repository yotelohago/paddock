package api

import (
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestLabeledEnrollmentTokenListAndRevoke(t *testing.T) {
	h := newHarness(t)
	label := "  web launch template "
	var et protocol.EnrollmentTokenResponse
	if code := h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1000, ExpiresInHours: 24 * 90, Label: &label}, &et); code != 201 {
		t.Fatalf("create %d", code)
	}
	if et.ID == "" || !strings.HasPrefix(et.Token, "et_"+et.ID+".") || et.Label == nil || *et.Label != "web launch template" {
		t.Fatalf("response %+v", et)
	}
	for _, hw := range []string{"hw-a", "hw-b"} {
		if code := h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: hw, Hostname: hw}, &protocol.EnrollResponse{}); code != 201 {
			t.Fatalf("enroll %s: %d", hw, code)
		}
	}
	var list []protocol.EnrollmentTokenInfo
	h.do("GET", "/api/v1/enrollment-tokens", adminToken, nil, &list)
	if len(list) != 1 || list[0].ID != et.ID || list[0].Used != 2 || list[0].UsesRemaining != 998 || list[0].LastUsedAt == nil || list[0].CreatedBy == nil {
		t.Fatalf("list %+v", list)
	}
	// Used-up tokens drop out of the list.
	var one protocol.EnrollmentTokenResponse
	h.do("POST", "/api/v1/enrollment-tokens", adminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &one)
	h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: one.Token, HardwareUUID: "hw-c", Hostname: "c"}, &protocol.EnrollResponse{})
	h.do("GET", "/api/v1/enrollment-tokens", adminToken, nil, &list)
	if len(list) != 1 {
		t.Fatalf("used-up token still listed: %+v", list)
	}

	if code := h.do("DELETE", "/api/v1/enrollment-tokens/"+et.ID, adminToken, nil, nil); code != 204 {
		t.Fatalf("revoke %d", code)
	}
	if code := h.do("POST", "/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: et.Token, HardwareUUID: "hw-d", Hostname: "d"}, &protocol.EnrollResponse{}); code != 401 {
		t.Fatalf("enroll after revoke: %d", code)
	}
	if code := h.do("DELETE", "/api/v1/enrollment-tokens/"+et.ID, adminToken, nil, nil); code != 404 {
		t.Fatalf("second revoke %d", code)
	}
	if code := h.do("GET", "/api/v1/enrollment-tokens", "", nil, nil); code != 401 {
		t.Fatalf("list without admin token: %d", code)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit", adminToken, nil, &audit)
	seen := map[string]bool{}
	for _, a := range audit {
		if a.Summary != nil && strings.Contains(*a.Summary, "web launch template") {
			seen[a.Action] = true
		}
		if a.Summary != nil && strings.Contains(*a.Summary, et.Token) {
			t.Fatal("audit holds the token")
		}
	}
	if !seen["enrollment.token.create"] || !seen["enrollment.token.revoke"] {
		t.Fatalf("audit %v", seen)
	}
}

func TestEnrollmentTokenLimits(t *testing.T) {
	h := newHarness(t)
	bad := "a\nb"
	long := strings.Repeat("x", protocol.MaxEnrollmentLabelLen+1)
	for name, req := range map[string]protocol.EnrollmentTokenRequest{
		"uses":    {Uses: protocol.MaxEnrollmentTokenUses + 1, ExpiresInHours: 1},
		"hours":   {Uses: 1, ExpiresInHours: protocol.MaxEnrollmentTokenHours + 1},
		"control": {Uses: 1, ExpiresInHours: 1, Label: &bad},
		"long":    {Uses: 1, ExpiresInHours: 1, Label: &long},
	} {
		if code := h.do("POST", "/api/v1/enrollment-tokens", adminToken, req, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
}
