package platform

import (
	"context"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Runs on Windows CI: the real service list and states.
func TestWindowsServices(t *testing.T) {
	states, list, err := windowsServices()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 20 || len(states) != len(list) {
		t.Fatalf("only %d services (%d states)", len(list), len(states))
	}
	got, err := win{}.ServiceStates(context.Background(), []string{"EventLog", "no-such-service-xyz"})
	if err != nil {
		t.Fatal(err)
	}
	if got["EventLog"].State != protocol.ServiceRunning || got["EventLog"].PID == 0 {
		t.Errorf("EventLog: %+v", got["EventLog"])
	}
	if got["no-such-service-xyz"].State != protocol.ServiceRemoved {
		t.Errorf("missing service: %+v", got["no-such-service-xyz"])
	}
	if cpu, ok := (win{}).ProcessCPU(context.Background(), got["EventLog"].PID); !ok || cpu < 0 {
		t.Errorf("ProcessCPU: %v %v", cpu, ok)
	}
}
