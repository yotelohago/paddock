package alarms

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestTemperatureValue(t *testing.T) {
	c := 92.4
	m := protocol.Machine{Status: "online", Thermal: &protocol.Thermal{CPUTemp: &c}}
	if v := Value(protocol.MetricTemperature, m); v == nil || *v != 92.4 {
		t.Fatalf("%v", v)
	}
	if v := Value(protocol.MetricTemperature, protocol.Machine{Status: "online"}); v != nil {
		t.Fatal("no sensors: unknown, never fires")
	}
	m.Status = "offline"
	if v := Value(protocol.MetricTemperature, m); v != nil {
		t.Fatal("offline: stale value must not fire")
	}
	if err := (protocol.AlarmRuleRequest{Metric: protocol.MetricTemperature, Op: ">", Threshold: 90, Severity: "warning"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (protocol.AlarmRuleRequest{Metric: protocol.MetricTemperature, Op: "<", Threshold: 90, Severity: "warning"}).Validate(); err == nil {
		t.Fatal("< makes no sense for temperature")
	}
}
