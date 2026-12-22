package agentws

import (
	"context"
	"sync"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Containers: the hub asks a connected agent and waits for the answer with
// the same request id, like process lists. Nothing is stored.

type containerWaiters struct {
	mu sync.Mutex
	m  map[string]containerWaiter
}

type containerWaiter struct {
	machineID string
	ch        chan protocol.ContainerResponse
}

// RequestContainers sends req (its id is set here) to machineID's agent; ctx bounds the wait.
func (h *Handler) RequestContainers(ctx context.Context, machineID string, req protocol.ContainerRequest) (protocol.ContainerResponse, error) {
	id := protocol.NewULID(h.Clock.Now())
	req.RequestID = id
	ch := make(chan protocol.ContainerResponse, 1)
	h.containers.mu.Lock()
	if h.containers.m == nil {
		h.containers.m = map[string]containerWaiter{}
	}
	h.containers.m[id] = containerWaiter{machineID: machineID, ch: ch}
	h.containers.mu.Unlock()
	defer func() {
		h.containers.mu.Lock()
		delete(h.containers.m, id)
		h.containers.mu.Unlock()
	}()
	if !h.Send(machineID, protocol.TypeContainerRequest, req) {
		return protocol.ContainerResponse{}, ErrNotConnected
	}
	select {
	case r := <-ch:
		r.MachineID = machineID
		if r.Engines == nil {
			r.Engines = []protocol.ContainerEngine{}
		}
		return r, nil
	case <-ctx.Done():
		return protocol.ContainerResponse{}, ErrNoAnswer
	}
}

// deliverContainers hands an answer to whoever asked; others are dropped.
func (h *Handler) deliverContainers(from string, r protocol.ContainerResponse) {
	h.containers.mu.Lock()
	w, ok := h.containers.m[r.RequestID]
	h.containers.mu.Unlock()
	if !ok || w.machineID != from {
		return
	}
	select {
	case w.ch <- r:
	default:
	}
}
