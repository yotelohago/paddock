// Package platform hides OS-specific data collection behind one interface.
// OS-specific code lives in *_darwin.go / *_linux.go; parsers are OS-agnostic
// (parse.go) so they are unit-tested everywhere.
package platform

import (
	"context"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Info identifies the machine and OS.
type Info struct {
	OS           string // protocol.OSMacOS | protocol.OSLinux
	OSVersion    string
	OSBuild      string
	Hostname     string
	BootTime     time.Time
	HardwareUUID string // primary identity
	FirmwareUUID string // SMBIOS/DMI UUID (never from inside a container)
	MachineID    string // OS machine-id
	Serial       string
}

// Sample is the data for one heartbeat.
type Sample struct {
	UptimeSec      int64
	IdleSeconds    int64
	ConsoleUser    *string
	Load1          float64
	Load5, Load15  *float64 // nil where the OS has no load average (Windows)
	MemoryPressure string   // normal | warn | critical
	DiskFreeBytes  int64
}

// Collector fills part of an inventory. Errors are reported per collector.
type Collector interface {
	Name() string
	Timeout() time.Duration
	Collect(ctx context.Context, inv *protocol.Inventory) error
}

// Options configures collectors that run tools as a specific user.
type Options struct {
	LimaUser string // "" = console user
	BrewUser string // "" = owner of the Homebrew prefix
}

type Platform interface {
	Info(ctx context.Context) (Info, error)
	// Sample must be fast (no slow subprocesses): it runs every heartbeat.
	Sample(ctx context.Context) (Sample, error)
	// WatchPower blocks until ctx is done, calling emit for willSleep, didWake,
	// willPowerOff and willRestart. emit may block briefly (to send before sleeping).
	WatchPower(ctx context.Context, emit func(event string)) error
	Collectors(opts Options) []Collector
}

// New returns the platform for the running OS.
func New() Platform { return newPlatform() }

// memoryPressureFromPSI maps Linux PSI "some avg10" to a pressure level.
func memoryPressureFromPSI(avg10 float64) string {
	switch {
	case avg10 >= 40:
		return "critical"
	case avg10 >= 10:
		return "warn"
	}
	return "normal"
}

// collector is a function-backed Collector.
type collector struct {
	name    string
	timeout time.Duration
	fn      func(ctx context.Context, inv *protocol.Inventory) error
}

func (c collector) Name() string                                               { return c.name }
func (c collector) Timeout() time.Duration                                     { return c.timeout }
func (c collector) Collect(ctx context.Context, inv *protocol.Inventory) error { return c.fn(ctx, inv) }

const defaultTimeout = 10 * time.Second
