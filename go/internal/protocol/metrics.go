package protocol

import "time"

// MetricsHistory: CPU, memory and system-disk usage over time (SPEC §29),
// GET /api/v1/machines/{id}/metrics?hours=N.
type MetricsHistory struct {
	MachineID string         `json:"machineId"`
	Since     time.Time      `json:"since"`
	StepSec   int            `json:"stepSec"`
	Points    []MetricsPoint `json:"points"`
}

// MetricsPoint: averages over one step, in percent (disk I/O: per second);
// nil when not reported.
type MetricsPoint struct {
	At     time.Time `json:"at"`
	CPU    *float64  `json:"cpu,omitempty"`
	User   *float64  `json:"user,omitempty"`
	System *float64  `json:"system,omitempty"`
	IOWait *float64  `json:"iowait,omitempty"`
	Steal  *float64  `json:"steal,omitempty"`
	Memory *float64  `json:"memory,omitempty"`
	Cache  *float64  `json:"cache,omitempty"`
	Disk   *float64  `json:"disk,omitempty"`
	// Local disk I/O, per second (bytes and operations).
	DiskRead     *float64 `json:"diskRead,omitempty"`
	DiskWrite    *float64 `json:"diskWrite,omitempty"`
	DiskReadOps  *float64 `json:"diskReadOps,omitempty"`
	DiskWriteOps *float64 `json:"diskWriteOps,omitempty"`
}
