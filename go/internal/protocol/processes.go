package protocol

import "time"

// Process list (SPEC §29 step 2): the hub asks a connected agent for its
// processes while an admin looks at them; nothing is stored.
const (
	TypeProcessListRequest = "processListRequest" // hub -> agent
	TypeProcessList        = "processList"        // agent -> hub
)

// Caps on what one list carries.
const (
	MaxProcesses     = 3000
	MaxProcessCmdLen = 512
)

type ProcessListRequest struct {
	RequestID string `json:"requestId"`
}

type ProcessList struct {
	RequestID string        `json:"requestId"`
	MachineID string        `json:"machineId,omitempty"` // set by the hub in API responses
	SampledAt time.Time     `json:"sampledAt"`
	Totals    ProcessTotals `json:"totals"`
	Processes []ProcessInfo `json:"processes"`
	Truncated bool          `json:"truncated,omitempty"`
}

type ProcessTotals struct {
	Count      int      `json:"count"`
	Running    int      `json:"running"`
	Sleeping   int      `json:"sleeping"`
	Stopped    int      `json:"stopped,omitempty"`
	Zombie     int      `json:"zombie"`
	Users      int      `json:"users"`
	CPUPercent float64  `json:"cpuPercent"`
	MemPercent *float64 `json:"memPercent,omitempty"`
	Cores      int      `json:"cores,omitempty"`
}

// Process states.
const (
	ProcRunning  = "running"
	ProcSleeping = "sleeping"
	ProcIdle     = "idle"
	ProcStopped  = "stopped"
	ProcZombie   = "zombie"
	ProcOther    = "other"
)

type ProcessInfo struct {
	PID        int        `json:"pid"`
	PPID       int        `json:"ppid,omitempty"`
	Name       string     `json:"name"`
	Command    string     `json:"command,omitempty"`
	User       string     `json:"user,omitempty"`
	State      string     `json:"state"`
	CPUPercent float64    `json:"cpuPercent"` // of one core
	MemBytes   uint64     `json:"memBytes"`
	Threads    int        `json:"threads,omitempty"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
}
