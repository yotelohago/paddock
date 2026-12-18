package alarms

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

func online() protocol.Machine {
	return protocol.Machine{ID: "m1", Status: "online", Load1: ptr(1.0), MemoryPressure: ptr("normal"),
		DiskFreeBytes: ptr(int64(50e9)), LastInventoryAt: &t0,
		Summary: protocol.MachineSummary{DiskTotalBytes: ptr(int64(500e9)), CPUCores: ptr(4)}}
}

func TestValue(t *testing.T) {
	m := online()
	for metric, want := range map[string]float64{
		protocol.MetricOffline: 0, protocol.MetricLoadPerCore: 0.25, protocol.MetricMemoryPressure: 0,
		protocol.MetricDiskFreePercent: 10, protocol.MetricDiskFreeGB: 50, protocol.MetricPendingUpdates: 0,
	} {
		if v := Value(metric, m); v == nil || *v != want {
			t.Errorf("%s = %v, want %v", metric, v, want)
		}
	}
	m.Status = "offline"
	if v := Value(protocol.MetricOffline, m); v == nil || *v != 1 {
		t.Error("offline machine: offline should be 1")
	}
	if Value(protocol.MetricDiskFreePercent, m) != nil {
		t.Error("offline machine: its last disk sample is stale and must not be used")
	}
	for _, s := range []string{"unknown", "neverSeen"} {
		m.Status = s
		if Value(protocol.MetricOffline, m) != nil {
			t.Errorf("%s: offline must be unknown (the hub can't tell)", s)
		}
	}
	m = online()
	m.Summary.DiskTotalBytes = nil
	if Value(protocol.MetricDiskFreePercent, m) != nil {
		t.Error("no disk size: free % is unknown")
	}
}

func TestStepFiresAfterForSecAndClearsWithHysteresis(t *testing.T) {
	r := protocol.AlarmRule{ID: "r", Metric: protocol.MetricDiskFreePercent, Op: "<", Threshold: 10, ForSec: 300, Severity: "warning", Enabled: true}
	low, ok := online(), online()
	low.DiskFreeBytes = ptr(int64(20e9)) // 4%

	a, ev := Step(r, low, nil, t0)
	if a == nil || a.State != protocol.AlarmPending || ev != "" {
		t.Fatalf("t0: %+v %q, want pending", a, ev)
	}
	if a2, _ := Step(r, ok, a, t0.Add(time.Minute)); a2 != nil {
		t.Fatal("pending alarm whose condition went away should drop quietly")
	}
	a, _ = Step(r, low, a, t0.Add(4*time.Minute))
	if a.State != protocol.AlarmPending {
		t.Fatal("fired before forSec")
	}
	a, ev = Step(r, low, a, t0.Add(5*time.Minute))
	if a.State != protocol.AlarmFiring || ev != Fired || !a.FiredAt.Equal(t0.Add(5*time.Minute)) {
		t.Fatalf("at forSec: %+v %q, want fired", a, ev)
	}
	// Back to normal briefly, then low again: stays firing, no flap.
	a, ev = Step(r, ok, a, t0.Add(6*time.Minute))
	if a == nil || ev != "" || a.ClearingSince == nil {
		t.Fatalf("clearing: %+v %q", a, ev)
	}
	a, ev = Step(r, low, a, t0.Add(7*time.Minute))
	if a == nil || a.ClearingSince != nil || ev != "" {
		t.Fatal("condition came back: clearing should reset")
	}
	// Normal for ClearAfter (forSec/2 = 2.5 min) → resolved.
	a, _ = Step(r, ok, a, t0.Add(8*time.Minute))
	if a, ev = Step(r, ok, a, t0.Add(10*time.Minute)); a == nil {
		t.Fatal("resolved too early")
	}
	if a, ev = Step(r, ok, a, t0.Add(10*time.Minute+30*time.Second)); a != nil || ev != Resolved {
		t.Fatalf("want resolved, got %+v %q", a, ev)
	}
}

func TestStepUnknownValueKeepsState(t *testing.T) {
	r := protocol.AlarmRule{ID: "r", Metric: protocol.MetricOffline, Op: ">=", Threshold: 1, ForSec: 0, Severity: "critical", Enabled: true}
	m := online()
	m.Status = "offline"
	a, ev := Step(r, m, nil, t0)
	if a == nil || a.State != protocol.AlarmFiring || ev != Fired {
		t.Fatal("forSec 0 should fire immediately")
	}
	m.Status = "unknown" // hub restarted: no information
	if a2, ev := Step(r, m, a, t0.Add(time.Minute)); a2 == nil || ev != "" {
		t.Fatal("unknown status must neither fire nor clear")
	}
	m.Status = "online"
	if a2, ev := Step(r, m, a, t0.Add(2*time.Minute)); a2 != nil || ev != Resolved {
		t.Fatal("offline alarm should clear as soon as the machine is back")
	}
}

func TestEffectiveMachineRuleOverridesFleet(t *testing.T) {
	m1 := "m1"
	rules := []protocol.AlarmRule{
		{ID: "fleet-disk", Metric: protocol.MetricDiskFreePercent, Enabled: true},
		{ID: "fleet-offline", Metric: protocol.MetricOffline, Enabled: true},
		{ID: "fleet-off", Metric: protocol.MetricPendingUpdates, Enabled: false},
		{ID: "m1-disk", MachineID: &m1, Metric: protocol.MetricDiskFreePercent, Enabled: true},
		{ID: "m1-offline-off", MachineID: &m1, Metric: protocol.MetricOffline, Enabled: false},
	}
	ids := func(rs []protocol.AlarmRule) (out []string) {
		for _, r := range rs {
			out = append(out, r.ID)
		}
		return
	}
	if got := ids(Effective(rules, "m1")); len(got) != 1 || got[0] != "m1-disk" {
		t.Fatalf("m1: %v (own disk rule; offline turned off for m1; disabled fleet rule skipped)", got)
	}
	if got := ids(Effective(rules, "m2")); len(got) != 2 || got[0] != "fleet-disk" || got[1] != "fleet-offline" {
		t.Fatalf("m2: %v", got)
	}
}

func TestValidateRuleRequest(t *testing.T) {
	good := protocol.AlarmRuleRequest{Metric: "diskFreePercent", Op: "<", Threshold: 10, ForSec: 300, Severity: "warning", Enabled: true}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*protocol.AlarmRuleRequest){
		func(r *protocol.AlarmRuleRequest) { r.Metric = "cpuTemp" },
		func(r *protocol.AlarmRuleRequest) { r.Op = ">" }, // disk free "above" makes no sense
		func(r *protocol.AlarmRuleRequest) { r.Threshold = 150 },
		func(r *protocol.AlarmRuleRequest) { r.ForSec = -1 },
		func(r *protocol.AlarmRuleRequest) { r.Severity = "info" },
	} {
		r := good
		bad(&r)
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

// TestServiceEndToEnd: default rules from the migration, a real database, a
// fake clock — offline for 10 minutes fires, acknowledgement, history, events,
// and the alarm clears when the machine is removed.
func TestServiceEndToEnd(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "m1", HardwareUUID: "hw1", Hostname: "mini", Now: t0,
		AgentToken: store.TokenRecord{ID: "a1", Salt: []byte("s"), Hash: []byte("h"), CreatedAt: t0}}); err != nil {
		t.Fatal(err)
	}
	setStatus := func(s string) {
		if _, err := st.UpdateMachine(ctx, "m1", func(m *store.Machine) error { m.Status = s; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	clk := clock.NewFake(t0)
	bus := events.NewBus()
	evs, cancel := bus.Subscribe(16)
	defer cancel()
	var notified []string
	notify := func(kind string, a protocol.Alarm, machineID string, _ time.Time) {
		notified = append(notified, kind+":"+machineID+":"+a.Severity)
	}
	svc := &Service{Store: st, Views: views.Loader{Store: st}, Clock: clk, Bus: bus, Notify: notify}

	rules, _ := st.ListAlarmRules(ctx)
	if len(rules) != 3 {
		t.Fatalf("want 3 seeded fleet rules, got %d", len(rules))
	}

	setStatus("offline")
	svc.Sweep(ctx)
	list, _ := svc.List(ctx)
	if len(list) != 1 || list[0].State != protocol.AlarmPending || list[0].RuleID != "default-offline" {
		t.Fatalf("after going offline: %+v", list)
	}
	clk.Advance(10 * time.Minute)
	svc.Sweep(ctx)
	list, _ = svc.List(ctx)
	if len(list) != 1 || list[0].State != protocol.AlarmFiring || list[0].Severity != "critical" {
		t.Fatalf("after 10 min: %+v", list)
	}

	if _, err := svc.Acknowledge(ctx, "default-offline", "m1", "admin key 417f2c30"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Acknowledge(ctx, "default-disk", "m1", "x"); err != ErrNotFiring {
		t.Fatalf("acknowledging a non-firing alarm: %v", err)
	}
	// Survives a hub restart (fresh service, same database).
	svc2 := &Service{Store: st, Views: views.Loader{Store: st}, Clock: clk, Bus: bus, Notify: notify}
	list, _ = svc2.List(ctx)
	if len(list) != 1 || list[0].AcknowledgedBy == nil || *list[0].AcknowledgedBy != "admin key 417f2c30" {
		t.Fatalf("after restart: %+v", list)
	}

	setStatus("online")
	clk.Advance(time.Minute)
	svc2.Sweep(ctx)
	if list, _ = svc2.List(ctx); len(list) != 0 {
		t.Fatalf("back online: %+v", list)
	}
	hist, _ := st.ListAlarmEvents(ctx, "m1", 10)
	kinds := []string{}
	for _, e := range hist {
		kinds = append(kinds, e.Kind)
	}
	if len(kinds) != 3 || kinds[0] != Resolved || kinds[1] != Acknowledged || kinds[2] != Fired {
		t.Fatalf("history (newest first): %v", kinds)
	}
	// Notification channels hear firing and resolving, not pending or acknowledging.
	if strings.Join(notified, ",") != "fired:m1:critical,resolved:m1:critical" {
		t.Fatalf("notified: %v", notified)
	}

	// pending → firing → acknowledged → cleared = 4 events published.
	n := 0
	for len(evs) > 0 {
		e := <-evs
		if e.Type == protocol.TypeAlarmChanged {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("published %d alarm.changed events, want 4", n)
	}

	// A removed machine's alarms disappear (no "resolved" entry: it didn't recover).
	setStatus("offline")
	clk.Advance(11 * time.Minute)
	svc2.Sweep(ctx)
	clk.Advance(11 * time.Minute)
	svc2.Sweep(ctx)
	if list, _ = svc2.List(ctx); len(list) != 1 {
		t.Fatalf("offline again: %+v", list)
	}
	if err := st.DeleteMachine(ctx, "m1"); err != nil {
		t.Fatal(err)
	}
	svc2.Sweep(ctx)
	if list, _ = svc2.List(ctx); len(list) != 0 {
		t.Fatalf("after removing the machine: %+v", list)
	}
	if fresh, _ := st.ListAlarms(ctx); len(fresh) != 0 {
		t.Fatalf("stored alarms after removing the machine: %+v", fresh)
	}
}

func TestServiceRule(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	mid, nginx := "m1", "nginx.service"
	r := protocol.AlarmRule{ID: "s1", MachineID: &mid, Metric: protocol.MetricService, Op: ">=", Threshold: 1, Severity: "critical",
		Enabled: true, Target: &nginx, States: []string{protocol.ServiceStopped, protocol.ServiceFailed, protocol.ServiceRestarted}}
	m := func(state string, restarted *time.Time) protocol.Machine {
		return protocol.Machine{ID: mid, Status: "online", Services: []protocol.ServiceState{{Name: nginx, State: state, RestartedAt: restarted}}}
	}
	// Not reported yet: unknown, nothing happens.
	if a, ev := Step(r, protocol.Machine{ID: mid, Status: "online"}, nil, t0); a != nil || ev != "" {
		t.Fatalf("unreported: %+v %q", a, ev)
	}
	if a, _ := Step(r, m(protocol.ServiceRunning, nil), nil, t0); a != nil {
		t.Fatalf("running fired: %+v", a)
	}
	a, ev := Step(r, m(protocol.ServiceStopped, nil), nil, t0)
	if a == nil || ev != Fired || a.Target == nil || *a.Target != nginx {
		t.Fatalf("stopped: %+v %q", a, ev)
	}
	// Running again: clears at once.
	if a2, ev := Step(r, m(protocol.ServiceRunning, nil), a, t0.Add(time.Minute)); a2 != nil || ev != Resolved {
		t.Fatalf("back to running: %+v %q", a2, ev)
	}
	// A restart fires while it's recent, then clears.
	rs := t0.Add(-time.Minute)
	a, ev = Step(r, m(protocol.ServiceRunning, &rs), nil, t0)
	if a == nil || ev != Fired {
		t.Fatalf("restart: %+v %q", a, ev)
	}
	if a2, ev := Step(r, m(protocol.ServiceRunning, &rs), a, t0.Add(protocol.RestartHoldSec*time.Second)); a2 != nil || ev != Resolved {
		t.Fatalf("restart hold over: %+v %q", a2, ev)
	}
	// Offline machine: unknown, keeps the alarm as is.
	off := m(protocol.ServiceStopped, nil)
	off.Status = "offline"
	if v := ValueFor(r, off, t0); v != nil {
		t.Fatalf("offline value %v", *v)
	}
}

func TestEffectiveServiceRules(t *testing.T) {
	mid, a, b := "m1", "a.service", "b.service"
	rules := []protocol.AlarmRule{
		{ID: "1", MachineID: &mid, Metric: protocol.MetricService, Target: &a, Enabled: true},
		{ID: "2", MachineID: &mid, Metric: protocol.MetricService, Target: &b, Enabled: true},
		{ID: "3", Metric: protocol.MetricOffline, Enabled: true},
	}
	if got := Effective(rules, mid); len(got) != 3 {
		t.Fatalf("two services and the fleet offline rule should all apply: %+v", got)
	}
}

func TestFileAgeAndPortRules(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	mid, path, port := "m1", "/data/out", "8080"
	fileRule := protocol.AlarmRule{ID: "f", MachineID: &mid, Metric: protocol.MetricFileAge, Op: ">", Threshold: 7200, Severity: "critical", Enabled: true, Target: &path}
	portRule := protocol.AlarmRule{ID: "p", MachineID: &mid, Metric: protocol.MetricPort, Op: ">=", Threshold: 1, Severity: "critical", Enabled: true, Target: &port}
	m := protocol.Machine{ID: mid, Status: "online",
		Files: []protocol.FileState{{Path: path, Exists: true, AgeSec: 9000}},
		Ports: []protocol.PortState{{Port: 8080, Open: false}}}
	a, ev := Step(fileRule, m, nil, t0)
	if a == nil || ev != Fired {
		t.Fatalf("stale file: %+v %q", a, ev)
	}
	m.Files[0].AgeSec = 30
	if a2, ev := Step(fileRule, m, a, t0.Add(time.Minute)); a2 != nil || ev != Resolved {
		t.Fatalf("fresh again clears at once: %+v %q", a2, ev)
	}
	m.Files[0] = protocol.FileState{Path: path, AgeSec: protocol.MissingFileAgeSec}
	if a, ev := Step(fileRule, m, nil, t0); a == nil || ev != Fired {
		t.Fatalf("missing file fires: %+v %q", a, ev)
	}
	m.Files[0] = protocol.FileState{Path: path, Error: "permission denied"}
	if v := ValueFor(fileRule, m, t0); v != nil {
		t.Fatalf("unreadable is unknown, got %v", *v)
	}
	a, ev = Step(portRule, m, nil, t0)
	if a == nil || ev != Fired {
		t.Fatalf("closed port: %+v %q", a, ev)
	}
	m.Ports[0].Open = true
	if a2, ev := Step(portRule, m, a, t0.Add(time.Minute)); a2 != nil || ev != Resolved {
		t.Fatalf("open again: %+v %q", a2, ev)
	}
}

func TestOfflineInCloud(t *testing.T) {
	one := ptr(1.0)
	seen := t0
	m := protocol.Machine{ID: "m1", Status: "offline", LastSeenAt: &seen}
	cases := []struct {
		name  string
		v     *float64
		c     *CloudState
		want  *float64
		stale bool
	}{
		{"not an instance", one, nil, one, false},
		{"online", ptr(0.0), &CloudState{"stopped", t0.Add(time.Minute)}, ptr(0.0), false},
		{"unknown", nil, &CloudState{"stopped", t0.Add(time.Minute)}, nil, false},
		{"running: real problem", one, &CloudState{"running", t0.Add(time.Minute)}, one, false},
		{"stopped: expected", one, &CloudState{"stopped", t0.Add(time.Minute)}, ptr(0.0), false},
		{"stopping: expected", one, &CloudState{"stopping", t0.Add(time.Minute)}, ptr(0.0), false},
		{"terminated: expected", one, &CloudState{"terminated", t0.Add(time.Minute)}, ptr(0.0), false},
		{"checked before it went quiet: ask again", one, &CloudState{"running", t0.Add(-time.Minute)}, nil, true},
	}
	for _, c := range cases {
		got, stale := OfflineInCloud(c.v, m, c.c)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) || stale != c.stale {
			t.Errorf("%s: got %v stale %v", c.name, got, stale)
		}
	}
}

func TestOfflineAlarmOnStoppedInstance(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "m1", HardwareUUID: "hw1", Hostname: "web", Now: t0,
		AgentToken: store.TokenRecord{ID: "a1", Salt: []byte("s"), Hash: []byte("h"), CreatedAt: t0}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateMachine(ctx, "m1", func(m *store.Machine) error {
		m.Status, m.LastSeenAt = "offline", ptr(t0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(t0.Add(time.Second))
	cloud := &CloudState{State: "running", Checked: t0.Add(-2 * time.Minute)} // from before it went quiet
	kicks := 0
	svc := &Service{Store: st, Views: views.Loader{Store: st}, Clock: clk,
		Cloud: func(string) *CloudState { return cloud }, CloudRefresh: func() { kicks++ }}
	firing := func() int {
		list, _ := svc.List(ctx)
		n := 0
		for _, a := range list {
			if a.RuleID == "default-offline" && a.State == protocol.AlarmFiring {
				n++
			}
		}
		return n
	}

	// Stale state: no alarm yet, and discovery is asked to check.
	svc.Sweep(ctx)
	if list, _ := svc.List(ctx); len(list) != 0 || kicks != 1 {
		t.Fatalf("stale: alarms %+v, kicks %d", list, kicks)
	}
	// Discovery says it was stopped: no alarm, however long it stays off.
	cloud = &CloudState{State: "stopped", Checked: t0.Add(30 * time.Second)}
	for range 4 {
		clk.Advance(10 * time.Minute)
		svc.Sweep(ctx)
	}
	if list, _ := svc.List(ctx); len(list) != 0 {
		t.Fatalf("stopped instance alarmed: %+v", list)
	}
	// Started again but the agent stays quiet: that's a real problem.
	cloud = &CloudState{State: "running", Checked: clk.Now()}
	svc.Sweep(ctx)
	clk.Advance(10 * time.Minute)
	svc.Sweep(ctx)
	if firing() != 1 {
		t.Fatal("running instance with a silent agent didn't alarm")
	}
	// Stopping it resolves the alarm.
	cloud = &CloudState{State: "stopped", Checked: clk.Now()}
	svc.Sweep(ctx)
	if firing() != 0 {
		t.Fatal("stopping the instance didn't resolve the alarm")
	}
}
