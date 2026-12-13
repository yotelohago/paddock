package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

const ruleCols = `id, machine_id, metric, op, threshold, for_sec, severity, enabled, created_at, updated_at, target, states, stall_sec`

func scanRule(sc interface{ Scan(...any) error }) (protocol.AlarmRule, error) {
	var r protocol.AlarmRule
	var machine, target, states sql.NullString
	var created, updated int64
	if err := sc.Scan(&r.ID, &machine, &r.Metric, &r.Op, &r.Threshold, &r.ForSec, &r.Severity, &r.Enabled, &created, &updated,
		&target, &states, &r.StallSec); err != nil {
		return r, err
	}
	if machine.Valid {
		r.MachineID = &machine.String
	}
	if target.Valid {
		r.Target = &target.String
	}
	if states.Valid && states.String != "" {
		r.States = strings.Split(states.String, ",")
	}
	r.CreatedAt, r.UpdatedAt = time.UnixMilli(created).UTC(), time.UnixMilli(updated).UTC()
	return r, nil
}

func (s *SQLite) ListAlarmRules(ctx context.Context) ([]protocol.AlarmRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ruleCols+` FROM alarm_rules ORDER BY machine_id IS NOT NULL, metric, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.AlarmRule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) GetAlarmRule(ctx context.Context, id string) (protocol.AlarmRule, error) {
	r, err := scanRule(s.db.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM alarm_rules WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return r, ErrNotFound
	}
	return r, err
}

func (s *SQLite) PutAlarmRule(ctx context.Context, r protocol.AlarmRule) error {
	var states *string
	if len(r.States) > 0 {
		j := strings.Join(r.States, ",")
		states = &j
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO alarm_rules(`+ruleCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET machine_id=excluded.machine_id, metric=excluded.metric, op=excluded.op,
			threshold=excluded.threshold, for_sec=excluded.for_sec, severity=excluded.severity, enabled=excluded.enabled,
			updated_at=excluded.updated_at, target=excluded.target, states=excluded.states, stall_sec=excluded.stall_sec`,
		r.ID, r.MachineID, r.Metric, r.Op, r.Threshold, r.ForSec, r.Severity, r.Enabled, ms(r.CreatedAt), ms(r.UpdatedAt),
		r.Target, states, r.StallSec)
	return err
}

func (s *SQLite) DeleteAlarmRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alarm_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAlarms joins each state with its rule so the alarm carries the rule's
// current metric, threshold and severity.
func (s *SQLite) ListAlarms(ctx context.Context) ([]protocol.Alarm, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.rule_id, a.machine_id, r.metric, r.op, r.threshold, r.severity, r.target, a.state, a.value,
		a.since, a.fired_at, a.clearing_since, a.acknowledged_at, a.acknowledged_by, a.snoozed_until
		FROM alarm_states a JOIN alarm_rules r ON r.id = a.rule_id ORDER BY a.since`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Alarm{}
	for rows.Next() {
		var a protocol.Alarm
		var value sql.NullFloat64
		var since int64
		var by, target sql.NullString
		if err := rows.Scan(&a.RuleID, &a.MachineID, &a.Metric, &a.Op, &a.Threshold, &a.Severity, &target, &a.State, &value,
			&since, nt{&a.FiredAt}, nt{&a.ClearingSince}, nt{&a.AcknowledgedAt}, &by, nt{&a.SnoozedUntil}); err != nil {
			return nil, err
		}
		if value.Valid {
			a.Value = &value.Float64
		}
		if by.Valid {
			a.AcknowledgedBy = &by.String
		}
		if target.Valid {
			a.Target = &target.String
		}
		a.Since = time.UnixMilli(since).UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLite) PutAlarm(ctx context.Context, a protocol.Alarm) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO alarm_states(rule_id, machine_id, state, value, since, fired_at, clearing_since,
			acknowledged_at, acknowledged_by, snoozed_until) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(rule_id, machine_id) DO UPDATE SET state=excluded.state, value=excluded.value, since=excluded.since,
			fired_at=excluded.fired_at, clearing_since=excluded.clearing_since, acknowledged_at=excluded.acknowledged_at,
			acknowledged_by=excluded.acknowledged_by, snoozed_until=excluded.snoozed_until`,
		a.RuleID, a.MachineID, a.State, a.Value, ms(a.Since), ntv(a.FiredAt), ntv(a.ClearingSince),
		ntv(a.AcknowledgedAt), a.AcknowledgedBy, ntv(a.SnoozedUntil))
	return err
}

func (s *SQLite) DeleteAlarm(ctx context.Context, ruleID, machineID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM alarm_states WHERE rule_id = ? AND machine_id = ?`, ruleID, machineID)
	return err
}

func (s *SQLite) AddAlarmEvent(ctx context.Context, e protocol.AlarmEvent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO alarm_events(rule_id, machine_id, kind, at, metric, severity, value, actor) VALUES (?,?,?,?,?,?,?,?)`,
		e.RuleID, e.MachineID, e.Kind, ms(e.At), e.Metric, e.Severity, e.Value, e.Actor)
	return err
}

// ListAlarmEvents returns the newest events first; machineID "" = all machines.
func (s *SQLite) ListAlarmEvents(ctx context.Context, machineID string, limit int) ([]protocol.AlarmEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	q := `SELECT id, rule_id, machine_id, kind, at, metric, severity, value, actor FROM alarm_events`
	args := []any{}
	if machineID != "" {
		q += ` WHERE machine_id = ?`
		args = append(args, machineID)
	}
	q += ` ORDER BY at DESC, id DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.AlarmEvent{}
	for rows.Next() {
		var e protocol.AlarmEvent
		var at int64
		var value sql.NullFloat64
		var actor sql.NullString
		if err := rows.Scan(&e.ID, &e.RuleID, &e.MachineID, &e.Kind, &at, &e.Metric, &e.Severity, &value, &actor); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(at).UTC()
		if value.Valid {
			e.Value = &value.Float64
		}
		if actor.Valid {
			e.Actor = &actor.String
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLite) PruneAlarmEvents(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM alarm_events WHERE at < ?`, ms(before))
	return err
}
