package agentws

import "context"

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
