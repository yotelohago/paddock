package platform

import (
	"context"
	"os"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestDarwinServices(t *testing.T) {
	jobs, err := launchdJobs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) < 10 {
		t.Fatalf("only %d launchd jobs", len(jobs))
	}
	got, _ := darwin{}.ServiceStates(context.Background(), []string{"no.such.job.xyz"})
	if got["no.such.job.xyz"].State != protocol.ServiceRemoved {
		t.Errorf("%+v", got)
	}
	if cpu, ok := (darwin{}).ProcessCPU(context.Background(), os.Getpid()); !ok || cpu <= 0 {
		t.Errorf("ProcessCPU(self): %v %v", cpu, ok)
	}
}
