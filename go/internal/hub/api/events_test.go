package api

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// readClosed reads from c until the hub closes it; it fails if the stream
// stays open for wait.
func readClosed(t *testing.T, c *websocket.Conn, wait time.Duration) websocket.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if ctx.Err() != nil {
				t.Fatal("the event stream is still open")
			}
			return websocket.CloseStatus(err)
		}
	}
}

// A removed device's event stream ends when the key set removes it.
func TestEventsSocketClosedWhenDeviceRemoved(t *testing.T) {
	h := newHarness(t)
	owner, other := newSigner(t), newSigner(t)
	prOwner, prOther := h.pair(t, owner, "Alex's Mac"), h.pair(t, other, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{other, protocol.RoleViewer})
	evs := h.dial("/api/v1/events", prOther.AdminToken)
	defer evs.CloseNow()
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""})
	if c := readClosed(t, evs, 5*time.Second); c != websocket.StatusPolicyViolation {
		t.Fatalf("close status %v", c)
	}
}

// A declined device's event stream ends too.
func TestEventsSocketClosedWhenDeviceDeclined(t *testing.T) {
	h := newHarness(t)
	owner, pending := newSigner(t), newSigner(t)
	prOwner, prPending := h.pair(t, owner, "Alex's Mac"), h.pair(t, pending, "Someone's laptop")
	evs := h.dial("/api/v1/events", prPending.AdminToken)
	defer evs.CloseNow()
	if c := h.do("POST", "/api/v1/admin-devices/"+pending.keyID+"/decline", prOwner.AdminToken, nil, nil); c != 200 {
		t.Fatalf("decline: %d", c)
	}
	if c := readClosed(t, evs, 5*time.Second); c != websocket.StatusPolicyViolation {
		t.Fatalf("close status %v", c)
	}
}

// A change made outside this process (`paddock hub admins reset` writes the
// database directly, and no event is published) still ends a removed
// device's stream: every socket checks its token again periodically.
func TestEventsSocketClosedAfterOutOfProcessReset(t *testing.T) {
	h := newHarness(t)
	h.api.EventsRecheck = 50 * time.Millisecond
	owner, other := newSigner(t), newSigner(t)
	prOwner, prOther := h.pair(t, owner, "Alex's Mac"), h.pair(t, other, "Alex's iPhone")
	h.approve(t, owner, prOwner.AdminToken, member{owner, ""}, member{other, protocol.RoleAdmin})
	evs := h.dial("/api/v1/events", prOther.AdminToken)
	defer evs.CloseNow()
	keep := h.dial("/api/v1/events", prOwner.AdminToken)
	defer keep.CloseNow()
	if err := h.st.ResetAdminKeys(context.Background(), []string{owner.keyID}, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if c := readClosed(t, evs, 5*time.Second); c != websocket.StatusPolicyViolation {
		t.Fatalf("close status %v", c)
	}
	// The kept device's stream stays open.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, _, err := keep.Read(ctx); ctx.Err() == nil {
		t.Fatalf("the kept device's stream: %v", err)
	}
}
