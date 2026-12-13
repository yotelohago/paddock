package protocol

import "testing"

func TestServiceRuleValidate(t *testing.T) {
	mid, nginx := "m1", "nginx.service"
	ok := AlarmRuleRequest{MachineID: &mid, Metric: MetricService, Op: ">=", Threshold: 1, Severity: SeverityCritical,
		Target: &nginx, States: []string{ServiceStopped, ServiceNotResponding}, StallSec: 600}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := func(name string, f func(r *AlarmRuleRequest)) {
		r := ok
		r.States = append([]string(nil), ok.States...)
		f(&r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad("fleet-wide", func(r *AlarmRuleRequest) { r.MachineID = nil })
	bad("no target", func(r *AlarmRuleRequest) { r.Target = nil })
	bad("shell chars", func(r *AlarmRuleRequest) { s := "x;reboot"; r.Target = &s })
	bad("leading dash", func(r *AlarmRuleRequest) { s := "-x"; r.Target = &s })
	bad("no states", func(r *AlarmRuleRequest) { r.States = nil })
	bad("running fires", func(r *AlarmRuleRequest) { r.States = []string{ServiceRunning} })
	bad("repeated", func(r *AlarmRuleRequest) { r.States = []string{ServiceStopped, ServiceStopped} })
	bad("stall without notResponding", func(r *AlarmRuleRequest) { r.States = []string{ServiceStopped} })
	bad("notResponding without stall", func(r *AlarmRuleRequest) { r.StallSec = 0 })
	bad("target on disk rule", func(r *AlarmRuleRequest) { r.Metric, r.Op, r.Threshold = MetricDiskFreePercent, "<", 10 })
	for _, s := range []string{"Spooler", "getty@tty1.service", "com.example.web", "MSSQL$SQLEXPRESS", "Some Service Name"} {
		if err := ValidServiceName(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestCheckRuleValidate(t *testing.T) {
	mid := "m1"
	str := func(s string) *string { return &s }
	file := AlarmRuleRequest{MachineID: &mid, Metric: MetricFileAge, Op: ">", Threshold: 7200, Severity: SeverityWarning, Target: str("/data/out")}
	port := AlarmRuleRequest{MachineID: &mid, Metric: MetricPort, Op: ">=", Threshold: 1, Severity: SeverityCritical, Target: str("8080")}
	for _, r := range []AlarmRuleRequest{file, port} {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	win := file
	win.Target = str(`C:\Data\out`)
	if err := win.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]AlarmRuleRequest{
		"relative path":  func() AlarmRuleRequest { r := file; r.Target = str("data/out"); return r }(),
		"newline":        func() AlarmRuleRequest { r := file; r.Target = str("/data/\nout"); return r }(),
		"fleet file":     func() AlarmRuleRequest { r := file; r.MachineID = nil; return r }(),
		"under a minute": func() AlarmRuleRequest { r := file; r.Threshold = 10; return r }(),
		"remote host":    func() AlarmRuleRequest { r := port; r.Target = str("10.0.0.5:22"); return r }(),
		"port 0":         func() AlarmRuleRequest { r := port; r.Target = str("0"); return r }(),
		"states":         func() AlarmRuleRequest { r := port; r.States = []string{"stopped"}; return r }(),
	} {
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
