package api

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A replaced agent socket whose peer never answers the close handshake
// (coder/websocket waits up to 5 s for it) must not stall the agent hub:
// other machines' sends and lookups go on meanwhile.
func TestStuckReplacedSocketDoesNotStallOtherAgents(t *testing.T) {
	h := newHarness(t)
	stuck := enrollMachine(t, h, "HW-STUCK")
	other := enrollMachine(t, h, "HW-OTHER")
	a := h.dial("/agent/v1/connect", other.AgentToken)
	defer a.CloseNow()
	send(t, a, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	readUntil(t, a, protocol.TypeWelcome, &protocol.Welcome{})

	// The first socket stops reading: it will never answer a close frame.
	s1 := h.dial("/agent/v1/connect", stuck.AgentToken)
	defer s1.CloseNow()
	send(t, s1, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	time.Sleep(100 * time.Millisecond)
	// A second connection with the same token replaces it.
	s2 := h.dial("/agent/v1/connect", stuck.AgentToken)
	defer s2.CloseNow()
	time.Sleep(200 * time.Millisecond) // the replacement is under way

	start := time.Now()
	ok := h.api.Agents.Connected(other.AgentID) && h.api.Agents.Send(other.AgentID, protocol.TypeRequestInventory, map[string]any{})
	if d := time.Since(start); d > time.Second || !ok {
		t.Fatalf("another machine's lookup and send took %v (ok=%v) while a replaced socket closed", d, ok)
	}
	// The replacement itself still lands.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if m, err := h.st.GetMachine(t.Context(), stuck.AgentID); err == nil && m.Connected() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the replacing session never registered")
}
