package agentws

import (
	"context"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ResendWatches sends every connected agent its watch message again (after
// the public IP setting changed).
func (h *Handler) ResendWatches(ctx context.Context) {
	h.mu.Lock()
	ids := make([]string, 0, len(h.sessions))
	for id := range h.sessions {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	for _, id := range ids {
		h.SendWatch(ctx, id)
	}
}

// PushHubAddresses sends every connected agent the hub's addresses after
// they changed (SPEC §4.3). It returns how many got them.
func (h *Handler) PushHubAddresses(list []protocol.HubAddress) int {
	if list == nil {
		list = []protocol.HubAddress{}
	}
	return h.Broadcast(protocol.TypeHubAddresses, protocol.HubAddresses{Addresses: list})
}
