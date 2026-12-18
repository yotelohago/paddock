package alarms

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ErrNotFiring: only a firing alarm can be acknowledged or snoozed.
var ErrNotFiring = errors.New("no firing alarm for that rule and machine")

type key struct{ rule, machine string }

// Service keeps the current alarms in memory (values update every sweep) and
// writes through to the store when something significant changes.
type Service struct {
	Store     store.Store
	Views     views.Loader
	Clock     clock.Clock
	Bus       *events.Bus   // optional
	Retention time.Duration // alarm history (default 90 days)
	// Cloud gives the cloud instance state for a machine (nil: not an
	// instance discovery knows); CloudRefresh asks discovery to check now.
	// Both optional.
	Cloud        func(machineID string) *CloudState
	CloudRefresh func()
	// Notify hears every fired and resolved alarm (the notification
	// channels); it must not block. Optional.
	Notify func(kind string, a protocol.Alarm, machineID string, at time.Time)

	mu     sync.Mutex
	loaded bool
	alarms map[key]protocol.Alarm
}

func (s *Service) load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	list, err := s.Store.ListAlarms(ctx)
	if err != nil {
		return err
	}
	s.alarms = map[key]protocol.Alarm{}
	for _, a := range list {
		s.alarms[key{a.RuleID, a.MachineID}] = a
	}
	s.loaded = true
	return nil
}

// List returns the pending and firing alarms, oldest first.
func (s *Service) List(ctx context.Context) ([]protocol.Alarm, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	out := make([]protocol.Alarm, 0, len(s.alarms))
	for _, a := range s.alarms {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.Before(out[j].Since)
		}
		return out[i].RuleID+out[i].MachineID < out[j].RuleID+out[j].MachineID
	})
	return out, nil
}

// Sweep evaluates every effective rule on every machine.
func (s *Service) Sweep(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(ctx); err != nil {
		return err
	}
	rules, err := s.Store.ListAlarmRules(ctx)
	if err != nil {
		return err
	}
	machines, err := s.Store.ListMachines(ctx)
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	seen := map[key]bool{}
	refresh := false
	for _, sm := range machines {
		m, err := s.Views.Machine(ctx, sm)
		if err != nil {
			return err
		}
		var cloud *CloudState
		if s.Cloud != nil {
			cloud = s.Cloud(m.ID)
		}
		for _, r := range Effective(rules, m.ID) {
			k := key{r.ID, m.ID}
			seen[k] = true
			var prev *protocol.Alarm
			if a, ok := s.alarms[k]; ok {
				prev = &a
			}
			v := ValueFor(r, m, now)
			if r.Metric == protocol.MetricOffline {
				var stale bool
				v, stale = OfflineInCloud(v, m, cloud)
				refresh = refresh || stale
			}
			next, ev := StepValue(r, m.ID, v, prev, now)
			if err := s.apply(ctx, k, prev, next, ev, nil, now); err != nil {
				return err
			}
		}
	}
	if refresh && s.CloudRefresh != nil {
		s.CloudRefresh() // an agent on an instance went quiet: was it stopped?
	}
	// Rules deleted, disabled or overridden, and machines removed: clear quietly.
	for k, a := range s.alarms {
		if !seen[k] {
			prev := a
			if err := s.apply(ctx, k, &prev, nil, "", nil, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// apply stores next (nil = cleared), records ev, and announces significant changes.
func (s *Service) apply(ctx context.Context, k key, prev, next *protocol.Alarm, ev string, actor *string, now time.Time) error {
	if next == nil {
		delete(s.alarms, k)
	} else {
		s.alarms[k] = *next
	}
	if !significant(prev, next) {
		return nil
	}
	var err error
	if next == nil {
		err = s.Store.DeleteAlarm(ctx, k.rule, k.machine)
	} else {
		err = s.Store.PutAlarm(ctx, *next)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if ev != "" {
		src := next
		if src == nil {
			src = prev
		}
		e := protocol.AlarmEvent{RuleID: k.rule, MachineID: k.machine, Kind: ev, At: now, Metric: src.Metric, Severity: src.Severity, Actor: actor}
		if next != nil {
			e.Value = next.Value
		} else if prev != nil {
			e.Value = prev.Value
		}
		if err := s.Store.AddAlarmEvent(ctx, e); err != nil {
			return err
		}
		if ev == Fired || ev == Resolved {
			slog.Info("alarm "+ev, "machine", k.machine, "rule", k.rule, "metric", src.Metric, "severity", src.Severity)
			if s.Notify != nil {
				s.Notify(ev, *src, k.machine, now)
			}
		}
	}
	if s.Bus != nil {
		s.Bus.Publish(protocol.TypeAlarmChanged, protocol.AlarmChange{RuleID: k.rule, MachineID: k.machine, Alarm: next})
	}
	return nil
}

// Acknowledge marks a firing alarm as seen: it keeps firing, but stops
// counting toward badges and notifications until it resolves.
func (s *Service) Acknowledge(ctx context.Context, ruleID, machineID, actor string) (protocol.Alarm, error) {
	return s.update(ctx, ruleID, machineID, actor, Acknowledged, func(a *protocol.Alarm, now time.Time) {
		a.AcknowledgedAt, a.AcknowledgedBy = &now, &actor
	})
}

// Snooze silences a firing alarm until a time (nil = unsnooze).
func (s *Service) Snooze(ctx context.Context, ruleID, machineID string, until *time.Time, actor string) (protocol.Alarm, error) {
	return s.update(ctx, ruleID, machineID, actor, Snoozed, func(a *protocol.Alarm, _ time.Time) { a.SnoozedUntil = until })
}

func (s *Service) update(ctx context.Context, ruleID, machineID, actor, ev string, fn func(*protocol.Alarm, time.Time)) (protocol.Alarm, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(ctx); err != nil {
		return protocol.Alarm{}, err
	}
	k := key{ruleID, machineID}
	prev, ok := s.alarms[k]
	if !ok || prev.State != protocol.AlarmFiring {
		return protocol.Alarm{}, ErrNotFiring
	}
	next := prev
	now := s.Clock.Now()
	fn(&next, now)
	return next, s.apply(ctx, k, &prev, &next, ev, &actor, now)
}

// Run sweeps every interval and prunes history once a day until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	lastPrune := time.Time{}
	for {
		if err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			slog.Error("alarm sweep", "err", err)
		}
		if now := s.Clock.Now(); now.Sub(lastPrune) > 24*time.Hour {
			ret := s.Retention
			if ret <= 0 {
				ret = 90 * 24 * time.Hour
			}
			if err := s.Store.PruneAlarmEvents(ctx, now.Add(-ret)); err != nil && ctx.Err() == nil {
				slog.Error("alarm history prune", "err", err)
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
