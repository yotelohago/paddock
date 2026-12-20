package protocol

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Load-test recordings (SPEC §23, M11). Paddock observes a load test run
// with the user's own tool (k6, wrk, hey…); it never generates load. While a
// recording runs, the hub keeps a live traffic watch (§22) on its machines
// and stores their 1-second samples; the report is computed from them.

const (
	// TypeLoadTestChanged: hub → admin, a recording started, stopped or was deleted.
	TypeLoadTestChanged = "loadtest.changed"

	MaxLoadTestMachines     = 20
	MaxLoadTestMinutes      = 120
	DefaultLoadTestMinutes  = 60
	MaxRunningLoadTests     = 3
	MaxLoadTestNameRunes    = 80
	MaxLoadTestNoteRunes    = 500
	LoadTestSustainSeconds  = 30 // "sustained" = best average over this many seconds
	LoadTestSaturateSeconds = 5  // a limit counts once held this long
)

// LoadTestStartRequest is POST /api/v1/loadtests.
type LoadTestStartRequest struct {
	Name       string   `json:"name"`
	Note       string   `json:"note,omitempty"`
	MachineIDs []string `json:"machineIds"`
	Port       int      `json:"port"`
	// MaxMinutes: the recording stops by itself after this long (default 60, at most 120).
	MaxMinutes int `json:"maxMinutes,omitempty"`
}

func (r LoadTestStartRequest) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if utf8.RuneCountInString(r.Name) > MaxLoadTestNameRunes {
		return fmt.Errorf("name: at most %d characters", MaxLoadTestNameRunes)
	}
	if utf8.RuneCountInString(r.Note) > MaxLoadTestNoteRunes {
		return fmt.Errorf("note: at most %d characters", MaxLoadTestNoteRunes)
	}
	if len(r.MachineIDs) == 0 || len(r.MachineIDs) > MaxLoadTestMachines {
		return fmt.Errorf("1 to %d machines", MaxLoadTestMachines)
	}
	seen := map[string]bool{}
	for _, id := range r.MachineIDs {
		if id == "" || seen[id] {
			return fmt.Errorf("machine ids must be distinct and non-empty")
		}
		seen[id] = true
	}
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("port: 1 to 65535")
	}
	if r.MaxMinutes < 0 || r.MaxMinutes > MaxLoadTestMinutes {
		return fmt.Errorf("maxMinutes: 1 to %d", MaxLoadTestMinutes)
	}
	return nil
}

// LoadTestMachine: a target, with its name when the recording started (the
// report keeps it if the machine is removed later).
type LoadTestMachine struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Why a recording ended.
const (
	LoadTestStopped   = "stopped"   // an admin stopped it
	LoadTestTimeLimit = "timeLimit" // it reached MaxMinutes
)

// LoadTest is one recording.
type LoadTest struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Note      string            `json:"note,omitempty"`
	Port      int               `json:"port"`
	Machines  []LoadTestMachine `json:"machines"`
	CreatedBy string            `json:"createdBy"`
	StartedAt time.Time         `json:"startedAt"`
	// EndsBy: when it stops by itself if nobody stops it.
	EndsBy     time.Time  `json:"endsBy"`
	EndedAt    *time.Time `json:"endedAt,omitempty"`
	StopReason string     `json:"stopReason,omitempty"`
	Recording  bool       `json:"recording"`
	// Samples: how many 1-second samples are stored, all machines together.
	Samples int `json:"samples"`
}

// LoadTestList is GET /api/v1/loadtests, newest first.
type LoadTestList struct {
	Tests []LoadTest `json:"tests"`
}

// LoadTestChanged is the loadtest.changed event; Deleted means it's gone.
type LoadTestChanged struct {
	Test    LoadTest `json:"test"`
	Deleted bool     `json:"deleted,omitempty"`
}

// LoadTestPoint: one second of one machine, as stored.
type LoadTestPoint struct {
	At time.Time `json:"at"`
	// NewPerSec / Established: the recorded port (absent when the agent
	// couldn't read connections).
	NewPerSec   *float64 `json:"newPerSec,omitempty"`
	Established *int     `json:"established,omitempty"`
	// AcceptsPerSec: new inbound TCP connections on the whole machine.
	AcceptsPerSec     *float64 `json:"acceptsPerSec,omitempty"`
	ListenDropsPerSec *float64 `json:"listenDropsPerSec,omitempty"`
	CPUPercent        *float64 `json:"cpuPercent,omitempty"`
	MemUsedPercent    *float64 `json:"memUsedPercent,omitempty"`
	Load1             *float64 `json:"load1,omitempty"`
	ConntrackCount    *uint64  `json:"conntrackCount,omitempty"`
	ConntrackMax      *uint64  `json:"conntrackMax,omitempty"`
	RxBytesPerSec     float64  `json:"rxBytesPerSec"`
	TxBytesPerSec     float64  `json:"txBytesPerSec"`
}

// LoadTestPointFrom keeps what a report needs from a live sample.
func LoadTestPointFrom(at time.Time, port int, s TrafficSample) LoadTestPoint {
	p := LoadTestPoint{At: at, AcceptsPerSec: s.AcceptsPerSec, ListenDropsPerSec: s.ListenDropsPerSec,
		CPUPercent: s.CPUPercent, MemUsedPercent: s.MemUsedPercent, Load1: s.Load1,
		ConntrackCount: s.ConntrackCount, ConntrackMax: s.ConntrackMax,
		RxBytesPerSec: s.RxBytesPerSec, TxBytesPerSec: s.TxBytesPerSec}
	for _, pt := range s.Ports {
		if pt.Port == port {
			est := pt.Established
			p.Established, p.NewPerSec = &est, pt.NewPerSec
		}
	}
	return p
}

// LoadTestSamples is GET /api/v1/loadtests/{id}/samples: every stored
// second, per machine, in time order (for charts and CSV export).
type LoadTestSamples struct {
	TestID string           `json:"testId"`
	Series []LoadTestSeries `json:"series"`
}

type LoadTestSeries struct {
	MachineID string          `json:"machineId"`
	Points    []LoadTestPoint `json:"points"`
}

// Which counter a report's connection rates come from.
const (
	RateFromMachine = "machine" // every accepted inbound connection (the kernel's count; preferred)
	RateFromPort    = "port"    // new connections seen on the port between 1-s snapshots (misses short ones)
)

// Resources a machine can run out of during a test.
const (
	LimitCPU         = "cpu"         // CPU ≥ 90%
	LimitMemory      = "memory"      // memory ≥ 95%
	LimitConntrack   = "conntrack"   // the connection-tracking table ≥ 95% full (new connections dropped)
	LimitListenQueue = "listenQueue" // connections dropped on a full listen queue
)

// LoadTestSaturation: the first moment a limit held for LoadTestSaturateSeconds.
type LoadTestSaturation struct {
	Limit string    `json:"limit"`
	At    time.Time `json:"at"`
	// NewPerSec: the average connection rate over those seconds.
	NewPerSec      *float64 `json:"newPerSec,omitempty"`
	CPUPercent     *float64 `json:"cpuPercent,omitempty"`
	MemUsedPercent *float64 `json:"memUsedPercent,omitempty"`
	// ConntrackMax: the table's size, when the limit was connection tracking.
	ConntrackMax *uint64 `json:"conntrackMax,omitempty"`
}

// LoadTestMachineReport sums up one target.
type LoadTestMachineReport struct {
	MachineID  string `json:"machineId"`
	Name       string `json:"name"`
	Samples    int    `json:"samples"`
	RateSource string `json:"rateSource,omitempty"`
	// Peak: the highest one-second connection rate, and the machine then.
	PeakNewPerSec *float64       `json:"peakNewPerSec,omitempty"`
	AtPeak        *LoadTestPoint `json:"atPeak,omitempty"`
	// SustainedNewPerSec: the best average over LoadTestSustainSeconds.
	SustainedNewPerSec *float64            `json:"sustainedNewPerSec,omitempty"`
	MaxEstablished     *int                `json:"maxEstablished,omitempty"`
	MaxCPUPercent      *float64            `json:"maxCpuPercent,omitempty"`
	MaxMemUsedPercent  *float64            `json:"maxMemUsedPercent,omitempty"`
	MaxRxBytesPerSec   float64             `json:"maxRxBytesPerSec"`
	MaxTxBytesPerSec   float64             `json:"maxTxBytesPerSec"`
	ListenDrops        *float64            `json:"listenDrops,omitempty"`
	Saturation         *LoadTestSaturation `json:"saturation,omitempty"`
}

// LoadTestReport is GET /api/v1/loadtests/{id}.
type LoadTestReport struct {
	Test     LoadTest                `json:"test"`
	Machines []LoadTestMachineReport `json:"machines"`
}
