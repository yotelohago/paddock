package agent

import (
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// readThermal reads temperatures and fans (replaced in tests).
var readThermal = platform.ReadThermal

// thermal is the heartbeat's temperatures and fans; none where metrics
// aren't read (tests) or nothing is readable.
func (a *Agent) thermal() *protocol.Thermal {
	if a.readMetrics == nil {
		return nil
	}
	return readThermal()
}
