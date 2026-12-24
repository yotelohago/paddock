package status

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Transition is reported whenever a machine's state changes.
type Transition struct {
	Machine  store.Machine
	From, To State
	Reason   string
}

// Engine applies Compute to stored machines, persists transitions and status
// history, and runs the periodic sweeper (SPEC §8: every 5 s).
type Engine struct {
	Store        store.Store
	Clock        clock.Clock
	Config       Config
	OnTransition func(Transition) // optional; called after the transition is persisted
	Retention    time.Duration    // status_events retention (default 30 days)

	mu sync.Mutex // serializes recomputation between the sweeper and agent handlers
}

func InputFor(m *store.Machine) Input {
	in := Input{
		Connected:        m.Connected(),
		ConnectedAt:      m.ConnectedAt,
		DisconnectedAt:   m.DisconnectedAt,
		LastHeartbeatAt:  m.LastHeartbeatAt,
		LastPowerEventAt: m.LastPowerEventAt,
	}
	if m.LastPowerEvent != nil {
		in.LastPowerEvent = *m.LastPowerEvent
	}
	return in
}

// CurrentConfig returns the thresholds in effect (settings can change at runtime).
func (e *Engine) CurrentConfig() Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Config
}

// SetConfig replaces the thresholds and re-evaluates every machine.
func (e *Engine) SetConfig(ctx context.Context, cfg Config) {
	e.mu.Lock()
	e.Config = cfg
	e.mu.Unlock()
	if err := e.Sweep(ctx); err != nil {
		slog.Error("sweep after settings change", "err", err)
	}
}

// Recompute re-evaluates one machine and records a transition if its state changed.
func (e *Engine) Recompute(ctx context.Context, id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.recomputeLocked(ctx, id)
}

func (e *Engine) recomputeLocked(ctx context.Context, id string) error {
	now := e.Clock.Now()
	var tr *Transition
	m, err := e.Store.UpdateMachine(ctx, id, func(m *store.Machine) error {
		to, reason := Compute(InputFor(m), now, e.Config)
		if State(m.Status) == to {
			return nil
		}
		tr = &Transition{From: State(m.Status), To: to, Reason: reason}
		m.Status = string(to)
		m.StatusChangedAt = &now
		return nil
	})
	if err != nil || tr == nil {
		return err
	}
	tr.Machine = m
	if err := e.Store.AddStatusEvent(ctx, store.StatusEvent{MachineID: id, From: string(tr.From), To: string(tr.To), At: now, Reason: tr.Reason}); err != nil {
		return err
	}
	slog.Info("status change", "machine", id, "host", m.Hostname, "from", tr.From, "to", tr.To, "reason", tr.Reason)
	if e.OnTransition != nil {
		e.OnTransition(*tr)
	}
	return nil
}

// Sweep recomputes every machine once.
func (e *Engine) Sweep(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ms, err := e.Store.ListMachines(ctx)
	if err != nil {
		return err
	}
	now := e.Clock.Now()
	for i := range ms {
		if to, _ := Compute(InputFor(&ms[i]), now, e.Config); string(to) != ms[i].Status {
			if err := e.recomputeLocked(ctx, ms[i].ID); err != nil {
				slog.Error("sweep", "machine", ms[i].ID, "err", err)
			}
		}
	}
	return nil
}

// Run sweeps every interval until ctx is done, and prunes old history hourly.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	retention := e.Retention
	if retention == 0 {
		retention = 30 * 24 * time.Hour
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var lastPrune time.Time
	for {
		if err := e.Sweep(ctx); err != nil && ctx.Err() == nil {
			slog.Error("sweep", "err", err)
		}
		if now := e.Clock.Now(); now.Sub(lastPrune) > time.Hour {
			if err := e.Store.PruneStatusEvents(ctx, now.Add(-retention)); err != nil && ctx.Err() == nil {
				slog.Error("prune status events", "err", err)
			}
			if err := e.Store.PruneSamples(ctx, now.Add(-retention), now.Add(24*time.Hour)); err != nil && ctx.Err() == nil {
				slog.Error("prune samples", "err", err)
			}
			lastPrune = now
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// HubStarted records that the hub was offline since prevAlive: every machine with a
// known state gets a transition to Unknown at prevAlive. The next sweep moves them on.
func (e *Engine) HubStarted(ctx context.Context, prevAlive time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ms, err := e.Store.ListMachines(ctx)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Status == string(NeverSeen) || m.Status == string(Unknown) {
			continue
		}
		from := m.Status
		if _, err := e.Store.UpdateMachine(ctx, m.ID, func(m *store.Machine) error {
			m.Status, m.StatusChangedAt = string(Unknown), &prevAlive
			return nil
		}); err != nil {
			return err
		}
		if err := e.Store.AddStatusEvent(ctx, store.StatusEvent{MachineID: m.ID, From: from, To: string(Unknown), At: prevAlive, Reason: ReasonHubOffline}); err != nil {
			return err
		}
	}
	return nil
}

// Backfill rebuilds status history inside every hub-offline window covered by the
// given samples. It never changes the live status. Idempotent per window.
func (e *Engine) Backfill(ctx context.Context, machineID string, samples []store.Sample) error {
	if len(samples) == 0 {
		return nil
	}
	first, last := samples[0].SampledAt, samples[0].SampledAt
	for _, s := range samples {
		if s.SampledAt.Before(first) {
			first = s.SampledAt
		}
		if s.SampledAt.After(last) {
			last = s.SampledAt
		}
	}
	gaps, err := e.Store.HubDowntime(ctx, first, last)
	if err != nil {
		return err
	}
	for _, g := range gaps {
		// Use every stored sample in the window, not just this batch.
		all, err := e.Store.ListSamples(ctx, machineID, g.Start, g.End)
		if err != nil {
			return err
		}
		points := make([]Point, 0, len(all))
		for _, s := range all {
			p := Point{At: s.SampledAt, Event: s.Type}
			if s.Type == protocol.TypePower {
				var pw protocol.Power
				if json.Unmarshal(s.Data, &pw) != nil {
					continue
				}
				p.Event = pw.Event
			}
			points = append(points, p)
		}
		changes := Reconstruct(points, g.Start, g.End, e.Config)
		evs := make([]store.StatusEvent, 0, len(changes))
		prev := Unknown
		for _, c := range changes {
			evs = append(evs, store.StatusEvent{MachineID: machineID, From: string(prev), To: string(c.To), At: c.At, Reason: ReasonBackfill})
			prev = c.To
		}
		if err := e.Store.ReplaceStatusEvents(ctx, machineID, g.Start, g.End, ReasonBackfill, evs); err != nil {
			return err
		}
	}
	return nil
}
