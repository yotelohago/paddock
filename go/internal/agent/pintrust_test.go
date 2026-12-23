//go:build !readonly

package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func signedSet(t *testing.T, signer testKey, version int, keys ...protocol.AdminKey) *protocol.Signed {
	s := signer.sign(t, protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: rolesHub, Version: version, IssuedAt: time.Now().UTC(), Keys: keys})
	return &s
}

// SPEC §34.2: pinned keys get roles only from a signed key set the agent
// verifies against them, never from the hub's unsigned list.
func TestPinTrustRolesOnlyFromVerifiedSet(t *testing.T) {
	owner, viewer, other := newTestKey(t), newTestKey(t), newTestKey(t)
	// The (compromised) hub says the viewer is an owner (role "").
	offered := []protocol.AdminKey{owner.admin, viewer.admin}
	v3 := signedSet(t, owner, 3, withRole(owner, protocol.RoleOwner), withRole(viewer, protocol.RoleViewer))

	tr, err := PinTrust(rolesHub, offered, nil, v3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := protocol.KeyRole(tr.AdminKeys, viewer.admin.KeyID); r != protocol.RoleViewer || tr.KeySetVersion != 3 || tr.KeySet == nil {
		t.Fatalf("verified set: viewer %q, %+v", r, tr)
	}
	// Pinning only the viewer: the set (signed by the owner) can't be
	// verified, so the viewer gets no rights rather than owner.
	tr, err = PinTrust(rolesHub, offered, []string{viewer.admin.KeyID}, v3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := protocol.KeyRole(tr.AdminKeys, viewer.admin.KeyID); r != RoleUnverified || !RolesUnverified(tr.AdminKeys) || tr.KeySetVersion != 0 {
		t.Fatalf("unverifiable set: %q %+v", r, tr)
	}
	a := roleAgent(t, tr.AdminKeys...)
	_, err = a.verifyCommand(roleBatch(t, viewer, "C1", protocol.KindRefreshInventory, nil), time.Now().UTC())
	var rj *rejection
	if !errors.As(err, &rj) || rj.reason != protocol.RejectRole {
		t.Fatalf("an unverified key ran a command: %v", err)
	}
	// No set at all (a hub at version 0): owners, as before roles.
	tr, _ = PinTrust(rolesHub, []protocol.AdminKey{withRole(viewer, protocol.RoleViewer)}, nil, nil, 0)
	if r, _ := protocol.KeyRole(tr.AdminKeys, viewer.admin.KeyID); r != protocol.RoleOwner {
		t.Fatalf("version 0: %q", r)
	}
	// A hub that hides the set from a machine that had one doesn't make owners.
	tr, _ = PinTrust(rolesHub, offered, nil, nil, 2)
	if !RolesUnverified(tr.AdminKeys) || tr.KeySetVersion != 2 {
		t.Fatalf("hidden set: %+v", tr)
	}
	// An older set than the machine had (a replay) isn't used either.
	tr, _ = PinTrust(rolesHub, offered, nil, v3, 4)
	if !RolesUnverified(tr.AdminKeys) || tr.KeySetVersion != 4 {
		t.Fatalf("older set: %+v", tr)
	}
	// A set signed by a pinned key is trusted as a whole: the other keys
	// and their roles come from it.
	tr, _ = PinTrust(rolesHub, []protocol.AdminKey{owner.admin, other.admin}, []string{owner.admin.KeyID},
		signedSet(t, owner, 5, withRole(owner, protocol.RoleOwner), withRole(other, protocol.RoleOperator)), 0)
	if r, _ := protocol.KeyRole(tr.AdminKeys, other.admin.KeyID); r != protocol.RoleOperator || len(tr.AdminKeys) != 2 {
		t.Fatalf("whole set: %q %+v", r, tr)
	}
}

// Recovery (SPEC §34.2): the machine trusted v1 {A owner, B viewer}; the
// hub's owner reset it to C, and `trust reset --admin-keys C` pinned C, whose
// role v1 can't tell (A signed it). C can run nothing until it signs v2,
// which this machine accepts; a set signed by a key it didn't pin is not.
func TestTrustResetThenFirstSignedSet(t *testing.T) {
	a1, b, c := newTestKey(t), newTestKey(t), newTestKey(t)
	v1 := signedSet(t, a1, 1, withRole(a1, protocol.RoleOwner), withRole(b, protocol.RoleViewer))
	ag := roleAgent(t, withRole(a1, protocol.RoleOwner), withRole(b, protocol.RoleViewer))
	ag.trust.KeySetVersion, ag.trust.KeySet = 1, v1

	tr, err := PinTrust(rolesHub, []protocol.AdminKey{c.admin}, []string{c.admin.KeyID}, v1, ag.trust.KeySetVersion)
	if err != nil {
		t.Fatal(err)
	}
	ag.trust = tr
	if ag.applyKeySet(*v1) {
		t.Fatal("re-applied v1")
	}
	if _, err := ag.verifyCommand(roleBatch(t, c, "C1", protocol.KindShell, map[string]any{"script": "uptime"}), time.Now().UTC()); err == nil {
		t.Fatal("C ran a command before any signed set")
	}
	if ag.applyKeySet(*signedSet(t, b, 2, withRole(b, protocol.RoleOwner))) {
		t.Fatal("a set signed by a key this machine didn't pin")
	}
	if !ag.applyKeySet(*signedSet(t, c, 2, withRole(c, protocol.RoleOwner), withRole(b, protocol.RoleViewer))) {
		t.Fatal("v2 signed by the pinned key was refused")
	}
	if RolesUnverified(ag.trust.AdminKeys) || ag.trust.KeySetVersion != 2 {
		t.Fatalf("after v2: %+v", ag.trust)
	}
	if _, err := ag.verifyCommand(roleBatch(t, c, "C2", protocol.KindShell, map[string]any{"script": "uptime"}), time.Now().UTC()); err != nil {
		t.Fatalf("C after v2: %v", err)
	}
	// From now on the normal rules apply: the viewer can't sign.
	if ag.applyKeySet(*signedSet(t, b, 3, withRole(b, protocol.RoleOwner))) {
		t.Fatal("the viewer promoted itself")
	}
}

// Trust on first key only right after enrollment: later, an agent that
// pinned no keys ignores the keys a hub announces (trust reset instead).
func TestTOFUOnlyRightAfterEnrollment(t *testing.T) {
	k := newTestKey(t)
	w := protocol.Welcome{HubID: rolesHub, AdminKeys: []protocol.AdminKey{k.admin}}
	for _, c := range []struct {
		name     string
		enrolled time.Time
		trusts   bool
	}{
		{"just enrolled", time.Now().Add(-time.Minute), true},
		{"enrolled long ago", time.Now().Add(-2 * TOFUWindow), false},
		{"no enrollment time (older trust file)", time.Time{}, false},
	} {
		a := agentTrusting(t, rolesHub)
		a.trust.EnrolledAt = c.enrolled
		a.applyWelcomeTrust(w)
		if got := len(a.trust.AdminKeys) == 1; got != c.trusts {
			t.Errorf("%s: trusted the announced key: %v", c.name, got)
		}
	}
}
