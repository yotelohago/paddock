package api

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// SPEC §34.2, "Adding a device": only a device that manages access makes
// pairing codes; a code's role hint reaches the waiting device and the
// approver's list (never a grant); pending devices carry a verification code.
func TestPairingCodesAndRoleHints(t *testing.T) {
	h := newHarness(t)
	owner, viewer := newSigner(t), newSigner(t)
	prOwner := h.pair(t, owner, "Alex's Mac")
	prViewer := h.pair(t, viewer, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleViewer})

	if c := h.do("POST", "/api/v1/admin-devices/pairing-code", prViewer.AdminToken, protocol.PairingCodeRequest{}, nil); c != 403 {
		t.Fatalf("a viewer makes a pairing code: %d", c)
	}
	if c := h.do("POST", "/api/v1/admin-devices/pairing-code", prOwner.AdminToken, protocol.PairingCodeRequest{Role: "superuser"}, nil); c != 400 {
		t.Fatalf("unknown role hint: %d", c)
	}
	var pc protocol.PairingCode
	if c := h.do("POST", "/api/v1/admin-devices/pairing-code", prOwner.AdminToken, protocol.PairingCodeRequest{Role: protocol.RoleOperator}, &pc); c != 201 {
		t.Fatalf("owner makes a pairing code: %d", c)
	}
	if pc.Code == "" || pc.Role != protocol.RoleOperator || !pc.ExpiresAt.After(h.clock.Now()) {
		t.Fatalf("pairing code %+v", pc)
	}

	newcomer := newSigner(t)
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: pc.Code, AdminPublicKey: newcomer.pub, DeviceName: "Sam's Pixel"}, &pr); c != 201 {
		t.Fatalf("pair with the owner's code: %d", c)
	}
	if pr.Approved || pr.RoleHint != protocol.RoleOperator {
		t.Fatalf("pair response %+v", pr)
	}
	// The hint grants nothing: the waiting device still sees nothing.
	if c := h.do("GET", "/api/v1/machines", pr.AdminToken, nil, nil); c != 403 {
		t.Fatalf("pending device reads machines: %d", c)
	}
	var d protocol.AdminDevices
	h.do("GET", "/api/v1/admin-devices", prOwner.AdminToken, nil, &d)
	found := false
	for _, x := range d.Devices {
		switch x.KeyID {
		case newcomer.keyID:
			found = true
			if x.Status != protocol.DevicePending || x.RoleHint != protocol.RoleOperator || x.Role != "" {
				t.Errorf("pending device %+v", x)
			}
			if want := signing.VerificationCode(testHubID, newcomer.pub); x.VerificationCode != want || len(want) != 16 {
				t.Errorf("verification code %q, want %q", x.VerificationCode, want)
			}
		default:
			if x.VerificationCode != "" || x.RoleHint != "" {
				t.Errorf("approved device with pending fields %+v", x)
			}
		}
	}
	if !found {
		t.Fatal("the paired device isn't listed")
	}
	// The code was used once.
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: pc.Code, AdminPublicKey: newSigner(t).pub, DeviceName: "Other"}, nil); c != 401 {
		t.Fatalf("code used twice: %d", c)
	}
	// Approved with another role than the hint: the signed role wins, the hint goes.
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{viewer, protocol.RoleViewer}, member{newcomer, protocol.RoleViewer})
	d = protocol.AdminDevices{}
	h.do("GET", "/api/v1/admin-devices", prOwner.AdminToken, nil, &d)
	for _, x := range d.Devices {
		if x.KeyID == newcomer.keyID && (x.Role != protocol.RoleViewer || x.RoleHint != "" || x.VerificationCode != "") {
			t.Errorf("approved newcomer %+v", x)
		}
	}
}
