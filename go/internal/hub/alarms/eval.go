// Package alarms evaluates alarm rules on the hub (SPEC §21), so alarms fire
// while every admin Mac is asleep. Step is pure and table-tested; Service
// runs it over the fleet, persists changes, records history and publishes
// alarm.changed events.
package alarms

import (
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Value is the metric's current value for a machine, or nil when it isn't
// known right now (never seen, hub was down, or the machine isn't online so
// its last sample is stale). A nil value never fires or clears an alarm.
func Value(metric string, m protocol.Machine) *float64 {
	return ValueFor(protocol.AlarmRule{Metric: metric}, m, time.Time{})
}

// ValueFor is Value for a rule (service rules need its target and states).
func ValueFor(r protocol.AlarmRule, m protocol.Machine, now time.Time) *float64 {
	f := func(v float64) *float64 { return &v }
	metric := r.Metric
	switch metric {
	case protocol.MetricOffline:
		switch m.Status {
		case "offline", "unresponsive":
			return f(1)
		case "online", "sleeping", "shuttingDown":
			return f(0)
		}
		return nil
	case protocol.MetricPendingUpdates:
		if m.LastInventoryAt == nil {
			return nil
		}
		return f(float64(m.Summary.PendingUpdates))
	}
	if m.Status != "online" {
		return nil
	}
	switch metric {
	case protocol.MetricService:
		if r.Target == nil {
			return nil
		}
		for _, sv := range m.Services {
			if sv.Name != *r.Target {
				continue
			}
			for _, st := range r.States {
				if st == sv.State {
					return f(1)
				}
				if st == protocol.ServiceRestarted && sv.RestartedAt != nil &&
					now.Sub(*sv.RestartedAt) < protocol.RestartHoldSec*time.Second {
					return f(1)
				}
			}
			return f(0)
		}
		return nil // not reported (yet): unknown
	case protocol.MetricFileAge:
		if r.Target == nil {
			return nil
		}
		for _, fs := range m.Files {
			if fs.Path == *r.Target && fs.Error == "" {
				return f(float64(fs.AgeSec))
			}
		}
		return nil
	case protocol.MetricPort:
		if r.Target == nil {
			return nil
		}
		port, err := protocol.ParsePort(*r.Target)
		if err != nil {
			return nil
		}
		for _, ps := range m.Ports {
			if ps.Port == port {
				if ps.Open {
					return f(0)
				}
				return f(1)
			}
		}
		return nil
	case protocol.MetricLoadPerCore:
		if m.Load1 != nil && m.Summary.CPUCores != nil && *m.Summary.CPUCores > 0 {
			return f(*m.Load1 / float64(*m.Summary.CPUCores))
		}
	case protocol.MetricMemoryPressure:
		if m.MemoryPressure != nil {
			switch *m.MemoryPressure {
			case "normal":
				return f(0)
			case "warn":
				return f(1)
			case "critical":
				return f(2)
			}
		}
	case protocol.MetricDiskFreePercent:
		if m.DiskFreeBytes != nil && m.Summary.DiskTotalBytes != nil && *m.Summary.DiskTotalBytes > 0 {
			return f(100 * float64(*m.DiskFreeBytes) / float64(*m.Summary.DiskTotalBytes))
		}
	case protocol.MetricDiskFreeGB:
		if m.DiskFreeBytes != nil {
			return f(float64(*m.DiskFreeBytes) / 1e9)
		}
	case protocol.MetricTemperature:
		if m.Thermal != nil && m.Thermal.CPUTemp != nil {
			return f(*m.Thermal.CPUTemp)
		}
	}
	return nil
}

func compare(op string, v, t float64) bool {
	switch op {
	case ">":
		return v > t
	case ">=":
		return v >= t
	case "<":
		return v < t
	case "<=":
		return v <= t
	}
	return false
}

// ClearAfter is how long a firing alarm's condition must stay false before it
// resolves, so a value hovering at the threshold doesn't flap. Coming back
// online is unambiguous, so "offline" clears at once.
func ClearAfter(r protocol.AlarmRule) time.Duration {
	if r.Metric == protocol.MetricOffline || r.Metric == protocol.MetricService || r.Metric == protocol.MetricPort || r.Metric == protocol.MetricFileAge {
		return 0 // unambiguous: back online, or the service is fine again
	}
	d := time.Duration(r.ForSec) * time.Second / 2
	return min(max(d, time.Minute), 10*time.Minute)
}

// Event kinds recorded in the alarm history.
const (
	Fired        = "fired"
	Resolved     = "resolved"
	Acknowledged = "acknowledged"
	Snoozed      = "snoozed"
)

// CloudState is what the hub's cloud discovery says about the instance a
// machine runs on: its state ("running", "stopped", …) and when it was checked.
type CloudState struct {
	State   string
	Checked time.Time
}

// OfflineInCloud adjusts the "offline" value for a machine that is a cloud
// instance. An agent that is offline on an instance someone stopped is
// expected (0); on a running instance it's a real problem (the value stays
// 1). A state checked before the agent went quiet is stale: unknown (nil)
// until discovery checks again, so stopping an instance never fires the
// alarm in between. stale reports that case.
func OfflineInCloud(v *float64, m protocol.Machine, c *CloudState) (out *float64, stale bool) {
	if v == nil || *v == 0 || c == nil {
		return v, false
	}
	if m.LastSeenAt != nil && c.Checked.Before(*m.LastSeenAt) {
		return nil, true
	}
	if c.State == "running" {
		return v, false
	}
	zero := 0.0
	return &zero, false
}

// Step advances one rule on one machine. prev nil = ok; next nil = ok.
// event is Fired, Resolved or "".
func Step(r protocol.AlarmRule, m protocol.Machine, prev *protocol.Alarm, now time.Time) (next *protocol.Alarm, event string) {
	return StepValue(r, m.ID, ValueFor(r, m, now), prev, now)
}

// StepValue is Step with the metric's value already worked out.
func StepValue(r protocol.AlarmRule, machineID string, v *float64, prev *protocol.Alarm, now time.Time) (next *protocol.Alarm, event string) {
	if v == nil {
		if prev == nil {
			return nil, ""
		}
		a := withRule(*prev, r)
		return &a, ""
	}
	cond := compare(r.Op, *v, r.Threshold)
	forDur := time.Duration(r.ForSec) * time.Second

	if prev == nil {
		if !cond {
			return nil, ""
		}
		a := withRule(protocol.Alarm{RuleID: r.ID, MachineID: machineID, State: protocol.AlarmPending, Since: now}, r)
		a.Value = v
		if forDur <= 0 {
			a.State, a.FiredAt = protocol.AlarmFiring, &now
			return &a, Fired
		}
		return &a, ""
	}

	a := withRule(*prev, r)
	a.Value = v
	switch a.State {
	case protocol.AlarmPending:
		if !cond {
			return nil, "" // never fired: drop quietly
		}
		if now.Sub(a.Since) >= forDur {
			a.State, a.FiredAt = protocol.AlarmFiring, &now
			return &a, Fired
		}
		return &a, ""
	default: // firing
		if cond {
			a.ClearingSince = nil
			return &a, ""
		}
		if a.ClearingSince == nil {
			a.ClearingSince = &now
		}
		if now.Sub(*a.ClearingSince) >= ClearAfter(r) {
			return nil, Resolved
		}
		return &a, ""
	}
}

func withRule(a protocol.Alarm, r protocol.AlarmRule) protocol.Alarm {
	a.Metric, a.Op, a.Threshold, a.Severity, a.Target = r.Metric, r.Op, r.Threshold, r.Severity, r.Target
	return a
}

// Effective returns the enabled rules that apply to a machine: its own rules,
// plus fleet rules for metrics it has no rule of its own for. A disabled
// machine rule still overrides (that's how an alarm is turned off for one machine).
func Effective(rules []protocol.AlarmRule, machineID string) []protocol.AlarmRule {
	own := map[string]bool{}
	for _, r := range rules {
		if r.MachineID != nil && *r.MachineID == machineID {
			own[r.RuleKey()] = true
		}
	}
	var out []protocol.AlarmRule
	for _, r := range rules {
		mine := r.MachineID != nil && *r.MachineID == machineID
		fleet := r.MachineID == nil && !own[r.RuleKey()]
		if (mine || fleet) && r.Enabled {
			out = append(out, r)
		}
	}
	return out
}

// significant reports whether a change is worth persisting and announcing
// (value jitter alone is not).
func significant(prev, next *protocol.Alarm) bool {
	if (prev == nil) != (next == nil) {
		return true
	}
	if prev == nil {
		return false
	}
	p, n := *prev, *next
	return p.State != n.State || !p.Since.Equal(n.Since) || !eqTime(p.FiredAt, n.FiredAt) || !eqTime(p.ClearingSince, n.ClearingSince) ||
		p.Metric != n.Metric || p.Op != n.Op || p.Threshold != n.Threshold || p.Severity != n.Severity ||
		!eqTime(p.AcknowledgedAt, n.AcknowledgedAt) || !eqTime(p.SnoozedUntil, n.SnoozedUntil)
}

func eqTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
