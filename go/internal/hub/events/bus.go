// Package events is the in-process pub/sub that feeds /api/v1/events.
package events

import (
	"log/slog"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type Bus struct {
	mu   sync.Mutex
	subs map[*sub]struct{}
}

type sub struct {
	ch     chan protocol.Envelope
	closed bool
}

func NewBus() *Bus { return &Bus{subs: map[*sub]struct{}{}} }

// Subscribe returns a channel of events and a cancel func. A subscriber that
// falls more than buffer events behind is dropped (its channel is closed);
// clients refetch the full list on reconnect.
func (b *Bus) Subscribe(buffer int) (<-chan protocol.Envelope, func()) {
	s := &sub{ch: make(chan protocol.Envelope, buffer)}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	return s.ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.drop(s)
	}
}

func (b *Bus) drop(s *sub) {
	if !s.closed {
		s.closed = true
		close(s.ch)
		delete(b.subs, s)
	}
}

// Publish sends an event to all subscribers without blocking.
func (b *Bus) Publish(typ string, payload any) {
	env, err := protocol.NewEnvelope(typ, time.Now(), payload)
	if err != nil {
		slog.Error("event marshal", "type", typ, "err", err)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		select {
		case s.ch <- env:
		default:
			slog.Warn("dropping slow event subscriber")
			b.drop(s)
		}
	}
}
