package agent

import (
	"context"
	"runtime"
	"time"

	"github.com/yotelohago/paddock/go/internal/containers"
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Containers: engines and counts go in the inventory; everything else is
// answered live, never buffered (like the process list).

type containerCollector struct{ m *containers.Manager }

// ContainerCollector reports the machine's Docker and Podman engines.
func ContainerCollector(m *containers.Manager) platform.Collector { return containerCollector{m} }

func (containerCollector) Name() string           { return "containers" }
func (containerCollector) Timeout() time.Duration { return 20 * time.Second }
func (c containerCollector) Collect(ctx context.Context, inv *protocol.Inventory) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	inv.ContainerEngines = c.m.Inventory(ctx)
	return nil
}

// containerWait bounds one answer (stats take about a second per batch).
const containerWait = 8 * time.Second

func (a *Agent) answerContainers(req protocol.ContainerRequest) {
	if a.containers == nil || req.RequestID == "" || len(req.RequestID) > 64 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), containerWait)
	defer cancel()
	var resp protocol.ContainerResponse
	switch req.Op {
	case protocol.ContainerOpLogs:
		resp = a.containers.Logs(ctx, req)
	case protocol.ContainerOpOverview, "":
		resp = a.containers.Overview(ctx, req)
	default:
		resp = protocol.ContainerResponse{RequestID: req.RequestID, SampledAt: time.Now().UTC(), Engines: []protocol.ContainerEngine{},
			Error: "this agent doesn't know " + req.Op + " (it may need an update)"}
	}
	a.sendLive(protocol.TypeContainerResponse, resp)
}
