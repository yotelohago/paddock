package svcstate

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestThermalKeptAndCleared(t *testing.T) {
	var tr Tracker
	c := 61.5
	tr.Update("M1", protocol.Heartbeat{Thermal: &protocol.Thermal{CPUTemp: &c, Sensors: []protocol.ThermalSensor{{Name: "CPU Tp01", Celsius: c}}}})
	if s := tr.Get("M1"); s.Thermal == nil || *s.Thermal.CPUTemp != 61.5 || len(s.Thermal.Sensors) != 1 {
		t.Fatalf("%+v", s.Thermal)
	}
	load := 1.0
	tr.Update("M1", protocol.Heartbeat{Load5: &load}) // stopped reporting temperatures
	if s := tr.Get("M1"); s.Thermal != nil {
		t.Fatalf("stale thermal kept: %+v", s.Thermal)
	}
}
