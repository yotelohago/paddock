package api

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// member is a key in a test key set with its role ("" = owner).
type member struct {
	s    *testSigner
	role string
}

// postKeySet signs the next key set with signer and posts it with token;
// it returns the status code.
func (h *harness) postKeySet(t *testing.T, signer *testSigner, token string, members ...member) int {
	t.Helper()
	var d protocol.AdminDevices
	if c := h.do("GET", "/api/v1/admin-devices", adminToken, nil, &d); c != 200 {
		t.Fatalf("admin devices: %d", c)
	}
	p := protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: testHubID, Version: d.KeySetVersion + 1, IssuedAt: h.clock.Now()}
	for _, m := range members {
		p.Keys = append(p.Keys, protocol.AdminKey{KeyID: m.s.keyID, PublicKey: m.s.pub, Role: m.role})
	}
	return h.do("POST", "/api/v1/admin-devices/keyset", token, signer.sign(t, p), nil)
}

// approve is postKeySet that must succeed.
func (h *harness) approve(t *testing.T, signer *testSigner, token string, members ...member) {
	t.Helper()
	if c := h.postKeySet(t, signer, token, members...); c != 200 {
		t.Fatalf("key set: %d", c)
	}
}
