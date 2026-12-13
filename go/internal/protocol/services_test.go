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
