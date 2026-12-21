package agentws

import (
	"context"
	"errors"
	"sync"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Process lists (SPEC §29 step 2): the hub asks a connected agent and waits
// for the answer with the same request id. Nothing is stored.

var (
	ErrNotConnected = errors.New("the machine isn't connected")
	ErrNoAnswer     = errors.New("the agent didn't answer (it may need an update)")
)

type procWaiters struct {
	mu sync.Mutex
	m  map[string]procWaiter
}

type procWaiter struct {
	machineID string
	ch        chan protocol.ProcessList
}

// RequestProcesses asks machineID's agent for its processes; ctx bounds the wait.
func (h *Handler) RequestProcesses(ctx context.Context, machineID string) (protocol.ProcessList, error) {
	id := protocol.NewULID(h.Clock.Now())
	ch := make(chan protocol.ProcessList, 1)
	h.procs.mu.Lock()
	if h.procs.m == nil {
		h.procs.m = map[string]procWaiter{}
	}
	h.procs.m[id] = procWaiter{machineID: machineID, ch: ch}
	h.procs.mu.Unlock()
	defer func() {
		h.procs.mu.Lock()
		delete(h.procs.m, id)
		h.procs.mu.Unlock()
	}()
	if !h.Send(machineID, protocol.TypeProcessListRequest, protocol.ProcessListRequest{RequestID: id}) {
		return protocol.ProcessList{}, ErrNotConnected
	}
	select {
	case l := <-ch:
		l.MachineID = machineID
		return l, nil
	case <-ctx.Done():
		return protocol.ProcessList{}, ErrNoAnswer
	}
}

// deliverProcesses hands an agent's answer to whoever asked; an answer
// nobody waits for (late, or from a machine that wasn't asked) is dropped.
func (h *Handler) deliverProcesses(from string, l protocol.ProcessList) {
	h.procs.mu.Lock()
	w, ok := h.procs.m[l.RequestID]
	h.procs.mu.Unlock()
	if !ok || w.machineID != from {
		return
	}
	select {
	case w.ch <- l:
	default:
	}
}
