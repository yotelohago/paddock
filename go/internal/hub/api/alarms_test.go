package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestAlarmEndpoints(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	now := h.clock.Now()
	if _, err := h.st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "m1", HardwareUUID: "hw1", Hostname: "mini", Now: now,
		AgentToken: store.TokenRecord{ID: "a1", Salt: []byte("s"), Hash: []byte("h"), CreatedAt: now}}); err != nil {
		t.Fatal(err)
	}

	var rules []protocol.AlarmRule
	if code := h.do("GET", "/api/v1/alarm-rules", "", nil, nil); code != 401 {
		t.Fatalf("unauthenticated: %d", code)
	}
	if code := h.do("GET", "/api/v1/alarm-rules", adminToken, nil, &rules); code != 200 || len(rules) != 3 {
		t.Fatalf("defaults: %d %d", code, len(rules))
	}

	m1, ghost := "m1", "nope"
	req := protocol.AlarmRuleRequest{MachineID: &m1, Metric: "offline", Op: ">=", Threshold: 1, ForSec: 60, Severity: "critical", Enabled: true}
	bad := req
	bad.MachineID = &ghost
	if code := h.do("POST", "/api/v1/alarm-rules", adminToken, bad, nil); code != 400 {
		t.Fatalf("unknown machine: %d", code)
	}
	bad = req
	bad.Op = "<"
	if code := h.do("POST", "/api/v1/alarm-rules", adminToken, bad, nil); code != 400 {
		t.Fatalf("invalid op: %d", code)
	}
	var rule protocol.AlarmRule
	if code := h.do("POST", "/api/v1/alarm-rules", adminToken, req, &rule); code != 201 || rule.ID == "" || *rule.MachineID != "m1" {
		t.Fatalf("create: %d %+v", code, rule)
	}
	req.ForSec = 120
	var updated protocol.AlarmRule
	if code := h.do("PUT", "/api/v1/alarm-rules/"+rule.ID, adminToken, req, &updated); code != 200 || updated.ForSec != 120 || !updated.CreatedAt.Equal(rule.CreatedAt) {
		t.Fatalf("update: %d %+v", code, updated)
	}
	moved := req
	moved.MachineID = nil
	if code := h.do("PUT", "/api/v1/alarm-rules/"+rule.ID, adminToken, moved, nil); code != 400 {
		t.Fatalf("moving a machine rule to the fleet: %d", code)
	}

	// Machine goes offline for 2 minutes: its own rule (120 s) fires.
	if _, err := h.st.UpdateMachine(ctx, "m1", func(m *store.Machine) error { m.Status = "offline"; return nil }); err != nil {
		t.Fatal(err)
	}
	ack := protocol.AlarmActionRequest{RuleID: rule.ID, MachineID: "m1"}
	h.api.Alarms.Sweep(ctx)
	if code := h.do("POST", "/api/v1/alarms/acknowledge", adminToken, ack, nil); code != 409 {
		t.Fatalf("acknowledging a pending alarm: %d", code)
	}
	h.clock.Advance(2 * time.Minute)
	h.api.Alarms.Sweep(ctx)
	var list []protocol.Alarm
	if code := h.do("GET", "/api/v1/alarms", adminToken, nil, &list); code != 200 || len(list) != 1 || list[0].State != "firing" || list[0].RuleID != rule.ID {
		t.Fatalf("alarms: %d %+v (the machine rule replaces the fleet offline rule)", code, list)
	}
	var a protocol.Alarm
	if code := h.do("POST", "/api/v1/alarms/acknowledge", adminToken, ack, &a); code != 200 || a.AcknowledgedAt == nil {
		t.Fatalf("acknowledge: %d %+v", code, a)
	}
	past := h.clock.Now().Add(-time.Hour)
	if code := h.do("POST", "/api/v1/alarms/snooze", adminToken, protocol.AlarmActionRequest{RuleID: rule.ID, MachineID: "m1", Until: &past}, nil); code != 400 {
		t.Fatalf("snooze into the past: %d", code)
	}
	later := h.clock.Now().Add(time.Hour)
	if code := h.do("POST", "/api/v1/alarms/snooze", adminToken, protocol.AlarmActionRequest{RuleID: rule.ID, MachineID: "m1", Until: &later}, &a); code != 200 || a.SnoozedUntil == nil {
		t.Fatalf("snooze: %d %+v", code, a)
	}
	var evs []protocol.AlarmEvent
	if code := h.do("GET", "/api/v1/alarm-events?machineId=m1", adminToken, nil, &evs); code != 200 || len(evs) != 3 || evs[0].Kind != "snoozed" {
		t.Fatalf("events: %d %+v", code, evs)
	}

	if code := h.do("DELETE", "/api/v1/alarm-rules/"+rule.ID, adminToken, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code := h.do("DELETE", "/api/v1/alarm-rules/"+rule.ID, adminToken, nil, nil); code != 404 {
		t.Fatalf("delete again: %d", code)
	}
	var audit []protocol.AuditEntry
	h.do("GET", "/api/v1/audit?limit=10", adminToken, nil, &audit)
	got := []string{}
	for _, e := range audit {
		got = append(got, e.Action)
	}
	if strings.Join(got, ",") != "alarmRule.delete,alarm.snooze,alarm.acknowledge,alarmRule.update,alarmRule.create" {
		t.Fatalf("audit: %v", got)
	}
	time.Sleep(50 * time.Millisecond) // let the background re-sweep finish before the database closes
}
