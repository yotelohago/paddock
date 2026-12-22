package protocol

import (
	"fmt"
	"math"
	"time"
)

// Alarms (SPEC §21): rules evaluated on the hub against what agents report.

const TypeAlarmChanged = "alarm.changed"

// Alarm metrics. Values are what the rule compares; see AlarmMetrics.
const (
	MetricOffline         = "offline"         // 1 while offline or unresponsive (not asleep or shut down), else 0
	MetricLoadPerCore     = "loadPerCore"     // 1-minute load average / CPU cores
	MetricMemoryPressure  = "memoryPressure"  // 0 normal, 1 warn, 2 critical
	MetricDiskFreePercent = "diskFreePercent" // free space on the system disk, 0–100
	MetricDiskFreeGB      = "diskFreeGB"      // free space on the system disk, GB (10^9 bytes)
	MetricPendingUpdates  = "pendingUpdates"  // number of pending software updates
	MetricService         = "service"         // 1 while the rule's service is in one of the rule's states, else 0
	MetricTemperature     = "temperature"     // the hottest CPU sensor, degrees Celsius (heartbeat thermal.cpuTemp)
)

// AlarmMetricInfo bounds each metric's threshold and says which comparisons make sense.
type AlarmMetricInfo struct {
	Min, Max float64
	Ops      []string
}

var AlarmMetrics = map[string]AlarmMetricInfo{
	MetricOffline:         {Min: 1, Max: 1, Ops: []string{">="}},
	MetricLoadPerCore:     {Min: 0, Max: 100, Ops: []string{">", ">="}},
	MetricMemoryPressure:  {Min: 1, Max: 2, Ops: []string{">="}},
	MetricDiskFreePercent: {Min: 0, Max: 100, Ops: []string{"<", "<="}},
	MetricDiskFreeGB:      {Min: 0, Max: 1_000_000, Ops: []string{"<", "<="}},
	MetricPendingUpdates:  {Min: 0, Max: 10_000, Ops: []string{">", ">="}},
	MetricService:         {Min: 1, Max: 1, Ops: []string{">="}},
	MetricFileAge:         {Min: 60, Max: 30 * 24 * 3600, Ops: []string{">"}},
	MetricPort:            {Min: 1, Max: 1, Ops: []string{">="}},
	MetricTemperature:     {Min: 30, Max: 130, Ops: []string{">", ">="}},
}

const (
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
	AlarmPending     = "pending" // condition true, waiting for forSec
	AlarmFiring      = "firing"
	MaxAlarmForSec   = 7 * 24 * 3600
)

// AlarmRule is a condition on one metric. MachineID nil = fleet default for
// every machine; a machine rule for the same metric replaces the fleet one for
// that machine (Enabled false there turns the alarm off for that machine).
type AlarmRule struct {
	ID        string  `json:"id"`
	MachineID *string `json:"machineId,omitempty"`
	Metric    string  `json:"metric"`
	// Service rules: the service (Target), the states that fire (States),
	// and for notResponding the no-CPU time (StallSec).
	Target    *string   `json:"target,omitempty"`
	States    []string  `json:"states,omitempty"`
	StallSec  int       `json:"stallSec,omitempty"`
	Op        string    `json:"op"` // > >= < <=
	Threshold float64   `json:"threshold"`
	ForSec    int       `json:"forSec"`
	Severity  string    `json:"severity"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// AlarmRuleRequest creates or replaces a rule (POST /api/v1/alarm-rules, PUT /api/v1/alarm-rules/{id}).
type AlarmRuleRequest struct {
	MachineID *string `json:"machineId,omitempty"`
	Metric    string  `json:"metric"`
	// Service rules: the service (Target), the states that fire (States),
	// and for notResponding the no-CPU time (StallSec).
	Target    *string  `json:"target,omitempty"`
	States    []string `json:"states,omitempty"`
	StallSec  int      `json:"stallSec,omitempty"`
	Op        string   `json:"op"`
	Threshold float64  `json:"threshold"`
	ForSec    int      `json:"forSec"`
	Severity  string   `json:"severity"`
	Enabled   bool     `json:"enabled"`
}

func (r AlarmRuleRequest) Validate() error {
	info, ok := AlarmMetrics[r.Metric]
	if !ok {
		return fmt.Errorf("unknown metric %q", r.Metric)
	}
	opOK := false
	for _, o := range info.Ops {
		opOK = opOK || o == r.Op
	}
	if !opOK {
		return fmt.Errorf("op %q is not valid for %s (use one of %v)", r.Op, r.Metric, info.Ops)
	}
	if math.IsNaN(r.Threshold) || r.Threshold < info.Min || r.Threshold > info.Max {
		return fmt.Errorf("threshold for %s must be between %g and %g", r.Metric, info.Min, info.Max)
	}
	if r.ForSec < 0 || r.ForSec > MaxAlarmForSec {
		return fmt.Errorf("forSec must be between 0 and %d", MaxAlarmForSec)
	}
	if r.Severity != SeverityWarning && r.Severity != SeverityCritical {
		return fmt.Errorf("severity must be %q or %q", SeverityWarning, SeverityCritical)
	}
	switch r.Metric {
	case MetricFileAge, MetricPort:
		if r.MachineID == nil {
			return fmt.Errorf("%s rules belong to one machine (machineId)", r.Metric)
		}
		if r.Target == nil {
			return fmt.Errorf("%s rules need a target (the path or port)", r.Metric)
		}
		if len(r.States) > 0 || r.StallSec != 0 {
			return fmt.Errorf("states and stallSec are only for %s rules", MetricService)
		}
		if r.Metric == MetricFileAge {
			return ValidWatchPath(*r.Target)
		}
		_, err := ParsePort(*r.Target)
		return err
	case MetricService:
	default:
		if r.Target != nil || len(r.States) > 0 || r.StallSec != 0 {
			return fmt.Errorf("target, states and stallSec are only for service, file and port rules")
		}
		return nil
	}
	if r.MachineID == nil {
		return fmt.Errorf("%s rules belong to one machine (machineId)", MetricService)
	}
	if r.Target == nil {
		return fmt.Errorf("%s rules need a target (the service name)", MetricService)
	}
	if err := ValidServiceName(*r.Target); err != nil {
		return err
	}
	if len(r.States) == 0 {
		return fmt.Errorf("choose at least one state that fires the alarm")
	}
	seen := map[string]bool{}
	for _, st := range r.States {
		ok := false
		for _, v := range ServiceRuleStates {
			ok = ok || v == st
		}
		if !ok || seen[st] {
			return fmt.Errorf("states: %q is not one of %v (or is repeated)", st, ServiceRuleStates)
		}
		seen[st] = true
	}
	if r.StallSec < 0 || r.StallSec > MaxStallSec || (r.StallSec > 0) != seen[ServiceNotResponding] {
		return fmt.Errorf("stallSec (1–%d) goes with the %s state, and only with it", MaxStallSec, ServiceNotResponding)
	}
	return nil
}

// RuleKey identifies what a rule watches on a machine: the metric, plus the
// service for service rules. A machine rule overrides the fleet rule with the same key.
func (r AlarmRule) RuleKey() string {
	if r.Target != nil {
		return r.Metric + "\x00" + *r.Target
	}
	return r.Metric
}

// Alarm is a rule that is pending or firing on a machine (ok alarms aren't listed).
type Alarm struct {
	RuleID         string     `json:"ruleId"`
	MachineID      string     `json:"machineId"`
	Metric         string     `json:"metric"`
	Op             string     `json:"op"`
	Threshold      float64    `json:"threshold"`
	Severity       string     `json:"severity"`
	Target         *string    `json:"target,omitempty"` // service rules: the service
	State          string     `json:"state"`            // pending | firing
	Value          *float64   `json:"value,omitempty"`
	Since          time.Time  `json:"since"`             // condition true since
	FiredAt        *time.Time `json:"firedAt,omitempty"` // when it started firing
	ClearingSince  *time.Time `json:"clearingSince,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledgedAt,omitempty"`
	AcknowledgedBy *string    `json:"acknowledgedBy,omitempty"`
	SnoozedUntil   *time.Time `json:"snoozedUntil,omitempty"`
}

// AlarmChange is the alarm.changed event: Alarm is nil when the alarm cleared.
type AlarmChange struct {
	RuleID    string `json:"ruleId"`
	MachineID string `json:"machineId"`
	Alarm     *Alarm `json:"alarm,omitempty"`
}

// AlarmActionRequest acknowledges or snoozes one alarm
// (POST /api/v1/alarms/acknowledge, /api/v1/alarms/snooze; Until nil = unsnooze).
type AlarmActionRequest struct {
	RuleID    string     `json:"ruleId"`
	MachineID string     `json:"machineId"`
	Until     *time.Time `json:"until,omitempty"`
}

// AlarmEvent is one entry of an alarm's history (GET /api/v1/alarm-events).
type AlarmEvent struct {
	ID        int64     `json:"id"`
	RuleID    string    `json:"ruleId"`
	MachineID string    `json:"machineId"`
	Kind      string    `json:"kind"` // fired | resolved | acknowledged | snoozed
	At        time.Time `json:"at"`
	Metric    string    `json:"metric"`
	Severity  string    `json:"severity"`
	Value     *float64  `json:"value,omitempty"`
	Actor     *string   `json:"actor,omitempty"`
}
