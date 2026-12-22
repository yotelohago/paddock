package protocol

import "fmt"

// Live mode: while an app shows a machine's detail, the hub asks its agent
// for heartbeats every few seconds instead of the configured interval. Apps
// hold a lease (POST /api/v1/live/watch, repeated every LiveRenewSeconds);
// the hub renews the agents every 10 s while any lease lasts and lets them
// fall back when the last one lapses. Fast heartbeats are ordinary
// heartbeats: the hub averages them into the same minute of history.

const (
	TypeLiveHeartbeat = "liveHeartbeat" // hub → agent

	// LiveWatchSeconds: how long a lease (and an agent's live mode) lasts unless renewed.
	LiveWatchSeconds = 30
	// LiveRenewSeconds: how often apps renew their lease.
	LiveRenewSeconds = 20
	// Interval bounds for live heartbeats, and the default.
	MinLiveIntervalSec     = 2
	MaxLiveIntervalSec     = 5
	DefaultLiveIntervalSec = 2
)

// LiveHeartbeat (hub → agent): heartbeat every IntervalSec for Seconds (0 stops).
type LiveHeartbeat struct {
	Seconds     int `json:"seconds"`
	IntervalSec int `json:"intervalSec"`
}

// LiveWatchRequest is POST /api/v1/live/watch: replaces what this admin
// watches live (empty stops). IntervalSec 0 means DefaultLiveIntervalSec.
type LiveWatchRequest struct {
	MachineIDs  []string `json:"machineIds"`
	IntervalSec int      `json:"intervalSec,omitempty"`
}

// LiveWatchResponse says which machines were asked (connected ones) and why
// the others weren't. An agent too old for live mode keeps its interval.
type LiveWatchResponse struct {
	Watching    []string          `json:"watching"`
	Unavailable map[string]string `json:"unavailable"`
	Seconds     int               `json:"seconds"`
	IntervalSec int               `json:"intervalSec"`
}

func (r LiveWatchRequest) Validate() error {
	if len(r.MachineIDs) > 50 {
		return fmt.Errorf("at most 50 machines")
	}
	if r.IntervalSec != 0 && (r.IntervalSec < MinLiveIntervalSec || r.IntervalSec > MaxLiveIntervalSec) {
		return fmt.Errorf("intervalSec: %d to %d", MinLiveIntervalSec, MaxLiveIntervalSec)
	}
	return nil
}

// Interval: the requested interval, or the default.
func (r LiveWatchRequest) Interval() int {
	if r.IntervalSec == 0 {
		return DefaultLiveIntervalSec
	}
	return r.IntervalSec
}
