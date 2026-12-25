package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/alarms"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Alarm rules are configuration, not commands: the admin token is enough
// (no Touch ID signature), and every change is audited (SPEC §21).

func (s *Server) alarmRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/alarm-rules", s.admin(protocol.ScopeAlarms, s.listAlarmRules))
	mux.Handle("POST /api/v1/alarm-rules", s.perm(protocol.PermHubSettings, s.createAlarmRule))
	mux.Handle("PUT /api/v1/alarm-rules/{id}", s.perm(protocol.PermHubSettings, s.replaceAlarmRule))
	mux.Handle("DELETE /api/v1/alarm-rules/{id}", s.perm(protocol.PermHubSettings, s.deleteAlarmRule))
	mux.Handle("GET /api/v1/alarms", s.admin(protocol.ScopeAlarms, s.listAlarms))
	mux.Handle("POST /api/v1/alarms/acknowledge", s.admin(protocol.ScopeOperate, s.acknowledgeAlarm))
	mux.Handle("POST /api/v1/alarms/snooze", s.admin(protocol.ScopeOperate, s.snoozeAlarm))
	mux.Handle("GET /api/v1/alarm-events", s.admin(protocol.ScopeAlarms, s.alarmEvents))
}

func (s *Server) listAlarmRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Store.ListAlarmRules(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) createAlarmRule(w http.ResponseWriter, r *http.Request) {
	now := s.Clock.Now()
	s.saveAlarmRule(w, r, protocol.AlarmRule{ID: protocol.NewULID(now), CreatedAt: now}, "alarmRule.create", http.StatusCreated)
}

func (s *Server) replaceAlarmRule(w http.ResponseWriter, r *http.Request) {
	cur, err := s.Store.GetAlarmRule(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such alarm rule")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	s.saveAlarmRule(w, r, cur, "alarmRule.update", http.StatusOK)
}

func (s *Server) saveAlarmRule(w http.ResponseWriter, r *http.Request, rule protocol.AlarmRule, action string, code int) {
	var req protocol.AlarmRuleRequest
	if !decode(w, r, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.MachineID != nil {
		if _, err := s.Store.GetMachine(r.Context(), *req.MachineID); errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "no such machine")
			return
		} else if err != nil {
			internalError(w, err)
			return
		}
	}
	if code == http.StatusOK && !sameMachine(rule.MachineID, req.MachineID) {
		writeError(w, http.StatusBadRequest, "a rule can't move between machines or between machine and fleet; create a new one")
		return
	}
	rule.MachineID, rule.Metric, rule.Op, rule.Threshold = req.MachineID, req.Metric, req.Op, req.Threshold
	rule.ForSec, rule.Severity, rule.Enabled, rule.UpdatedAt = req.ForSec, req.Severity, req.Enabled, s.Clock.Now()
	rule.Target, rule.States, rule.StallSec = req.Target, req.States, req.StallSec
	if err := s.Store.PutAlarmRule(r.Context(), rule); err != nil {
		internalError(w, err)
		return
	}
	s.auditAlarm(r, action, rule.MachineID, rule)
	s.resweep()
	s.rewatch(rule)
	writeJSON(w, code, rule)
}

func sameMachine(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Server) deleteAlarmRule(w http.ResponseWriter, r *http.Request) {
	rule, err := s.Store.GetAlarmRule(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such alarm rule")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	if err := s.Store.DeleteAlarmRule(r.Context(), rule.ID); err != nil {
		internalError(w, err)
		return
	}
	s.auditAlarm(r, "alarmRule.delete", rule.MachineID, rule)
	s.resweep()
	s.rewatch(rule)
	w.WriteHeader(http.StatusNoContent)
}

// rewatch sends the machine's agent its new watch list after a service rule changed.
func (s *Server) rewatch(rule protocol.AlarmRule) {
	watched := rule.Metric == protocol.MetricService || rule.Metric == protocol.MetricFileAge || rule.Metric == protocol.MetricPort
	if !watched || rule.MachineID == nil || s.Agents == nil {
		return
	}
	go s.Agents.SendWatch(context.Background(), *rule.MachineID)
}

// resweep re-evaluates right away so a rule change shows up without waiting
// for the next tick (and clears alarms of deleted or disabled rules).
func (s *Server) resweep() {
	if s.Alarms == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.Alarms.Sweep(ctx); err != nil {
			slog.Error("alarm sweep after rule change", "err", err)
		}
	}()
}

func (s *Server) listAlarms(w http.ResponseWriter, r *http.Request) {
	if s.Alarms == nil {
		writeJSON(w, http.StatusOK, []protocol.Alarm{})
		return
	}
	list, err := s.Alarms.List(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, filter(principal(r), protocol.ScopeAlarms, list, func(a protocol.Alarm) string { return a.MachineID }))
}

func (s *Server) acknowledgeAlarm(w http.ResponseWriter, r *http.Request) {
	s.alarmAction(w, r, "alarm.acknowledge", func(req protocol.AlarmActionRequest, actor string) (protocol.Alarm, error) {
		return s.Alarms.Acknowledge(r.Context(), req.RuleID, req.MachineID, actor)
	})
}

func (s *Server) snoozeAlarm(w http.ResponseWriter, r *http.Request) {
	s.alarmAction(w, r, "alarm.snooze", func(req protocol.AlarmActionRequest, actor string) (protocol.Alarm, error) {
		if req.Until != nil && !req.Until.After(s.Clock.Now()) {
			return protocol.Alarm{}, errBadSnooze
		}
		return s.Alarms.Snooze(r.Context(), req.RuleID, req.MachineID, req.Until, actor)
	})
}

var errBadSnooze = errors.New("until must be in the future (omit it to unsnooze)")

func (s *Server) alarmAction(w http.ResponseWriter, r *http.Request, action string, fn func(protocol.AlarmActionRequest, string) (protocol.Alarm, error)) {
	var req protocol.AlarmActionRequest
	if !decode(w, r, &req) {
		return
	}
	if s.Alarms == nil {
		writeError(w, http.StatusNotImplemented, "alarms are not available")
		return
	}
	// Handling an alarm needs alarms.handle on its machine (SPEC §34.4).
	if !principal(r).Allows(protocol.PermAlarmsHandle, req.MachineID) {
		writeError(w, http.StatusForbidden, "access: no grant of "+protocol.PermAlarmsHandle+" on this machine")
		return
	}
	actor := principal(r).Actor
	a, err := fn(req, actor)
	switch {
	case errors.Is(err, alarms.ErrNotFiring):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, errBadSnooze):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		internalError(w, err)
		return
	}
	s.auditAlarm(r, action, &req.MachineID, req)
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) alarmEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	evs, err := s.Store.ListAlarmEvents(r.Context(), r.URL.Query().Get("machineId"), limit)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, filter(principal(r), protocol.ScopeAlarms, evs, func(e protocol.AlarmEvent) string { return e.MachineID }))
}

func (s *Server) auditAlarm(r *http.Request, action string, machineID *string, args any) {
	actor := principal(r).Actor
	targets := []string{}
	if machineID != nil {
		targets = append(targets, *machineID)
	}
	b, _ := json.Marshal(args)
	if err := s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: action, Targets: targets, Args: b}); err != nil {
		slog.Error("audit", "action", action, "err", err)
	}
}
