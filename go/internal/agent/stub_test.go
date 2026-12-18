package agent

import (
	"context"

	"github.com/yotelohago/paddock/go/internal/platform"
)

// stubPlatform: a fixed machine for unit tests (both the full and the read-only build).
type stubPlatform struct{ consoleUser *string }

func (s stubPlatform) Info(context.Context) (platform.Info, error) {
	return platform.Info{OS: "linux", Hostname: "t", HardwareUUID: "HW"}, nil
}
func (s stubPlatform) Sample(context.Context) (platform.Sample, error) {
	return platform.Sample{ConsoleUser: s.consoleUser, MemoryPressure: "normal"}, nil
}
func (stubPlatform) WatchPower(ctx context.Context, emit func(string)) error {
	<-ctx.Done()
	return nil
}
func (stubPlatform) Collectors(platform.Options) []platform.Collector { return nil }
