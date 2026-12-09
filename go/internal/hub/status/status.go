// Package status is the only place machine status and activity are computed
// (SPEC §3). Everything here is a pure function of its inputs and "now".
package status

import "time"

type State string

const (
	Online       State = "online"
	Unresponsive State = "unresponsive"
	Sleeping     State = "sleeping"
	ShuttingDown State = "shuttingDown"
	Offline      State = "offline"
	NeverSeen    State = "neverSeen"
	// Unknown is only ever recorded in history (and briefly on hub start): the hub was offline.
	Unknown State = "unknown"
)

// Reasons recorded on transitions.
const (
	ReasonHeartbeat        = "heartbeat"
	ReasonConnected        = "connected"
	ReasonHeartbeatLate    = "heartbeatLate"
	ReasonHeartbeatTimeout = "heartbeatTimeout"
	ReasonSocketClosed     = "socketClosed"
	ReasonWillSleep        = "willSleep"
	ReasonWillPowerOff     = "willPowerOff"
	ReasonWillRestart      = "willRestart"
	ReasonShutdownElapsed  = "shutdownWindowElapsed"
	ReasonNeverConnected   = "neverConnected"
	ReasonHubOffline       = "hubOffline"
	ReasonBackfill         = "backfill"
)

type Config struct {
	UnresponsiveAfter time.Duration // default 45s
	OfflineAfter      time.Duration // default 120s
	ShutdownWindow    time.Duration // default 5m
	// DisconnectGrace: a socket that closed less than this long ago still counts as
	// connected, so a quick reconnect (e.g. on wake) doesn't record a fake "offline".
	DisconnectGrace time.Duration // default 3s
}

func DefaultConfig() Config {
	return Config{UnresponsiveAfter: 45 * time.Second, OfflineAfter: 120 * time.Second, ShutdownWindow: 5 * time.Minute, DisconnectGrace: 3 * time.Second}
}

// Input is the subset of machine state that status depends on.
type Input struct {
	Connected        bool       // agent socket currently open
	ConnectedAt      *time.Time // start of current/last session; nil = never connected
	DisconnectedAt   *time.Time // end of the last session
	LastHeartbeatAt  *time.Time
	LastPowerEvent   string // willSleep | didWake | willPowerOff | willRestart | ""
	LastPowerEventAt *time.Time
}

// Compute returns the state and the reason for it.
func Compute(in Input, now time.Time, cfg Config) (State, string) {
	if in.ConnectedAt == nil && in.LastHeartbeatAt == nil {
		return NeverSeen, ReasonNeverConnected
	}

	if !in.Connected && in.DisconnectedAt != nil && now.Sub(*in.DisconnectedAt) < cfg.DisconnectGrace {
		in.Connected = true // within the reconnect grace period
	}

	// lastAlive: most recent proof of life. A fresh connection counts, so a
	// machine is online right after it reconnects, before its first heartbeat.
	lastAlive := latest(in.LastHeartbeatAt, in.ConnectedAt)

	// Power events take precedence while nothing alive has been heard since.
	if in.LastPowerEventAt != nil && !lastAlive.After(*in.LastPowerEventAt) {
		switch in.LastPowerEvent {
		case "willSleep":
			return Sleeping, ReasonWillSleep
		case "willPowerOff", "willRestart":
			if now.Sub(*in.LastPowerEventAt) <= cfg.ShutdownWindow {
				if in.LastPowerEvent == "willRestart" {
					return ShuttingDown, ReasonWillRestart
				}
				return ShuttingDown, ReasonWillPowerOff
			}
			if !in.Connected {
				return Offline, ReasonShutdownElapsed
			}
		}
	}

	if !in.Connected {
		return Offline, ReasonSocketClosed
	}
	since := now.Sub(lastAlive)
	switch {
	case since > cfg.OfflineAfter:
		return Offline, ReasonHeartbeatTimeout
	case since > cfg.UnresponsiveAfter:
		return Unresponsive, ReasonHeartbeatLate
	}
	if in.LastHeartbeatAt == nil || in.ConnectedAt != nil && in.ConnectedAt.After(*in.LastHeartbeatAt) {
		return Online, ReasonConnected
	}
	return Online, ReasonHeartbeat
}

func latest(a, b *time.Time) time.Time {
	switch {
	case a == nil && b == nil:
		return time.Time{}
	case a == nil:
		return *b
	case b == nil:
		return *a
	case a.After(*b):
		return *a
	default:
		return *b
	}
}

type Activity string

const (
	Active          Activity = "active"
	Idle            Activity = "idle"
	Away            Activity = "away"
	NoUser          Activity = "noUser"
	ActivityUnknown Activity = "unknown"
)

// ActivityFor derives user activity from the latest heartbeat.
// hasHeartbeat=false means no heartbeat has been received yet.
func ActivityFor(hasHeartbeat bool, consoleUser *string, idleSeconds int64) Activity {
	switch {
	case !hasHeartbeat:
		return ActivityUnknown
	case consoleUser == nil || *consoleUser == "":
		return NoUser
	case idleSeconds < 5*60:
		return Active
	case idleSeconds <= 60*60:
		return Idle
	default:
		return Away
	}
}

// Point is one backfilled observation: a heartbeat or a power event.
type Point struct {
	At    time.Time
	Event string // "heartbeat" or a power event (willSleep, didWake, willPowerOff, willRestart)
}

// Change is a reconstructed state change.
type Change struct {
	At time.Time
	To State
}

// Reconstruct rebuilds what happened inside a hub-offline window [start, end]
// from an agent's buffered points (SPEC §3). The machine is Unknown at start.
// Returned changes all lie strictly inside the window.
func Reconstruct(points []Point, start, end time.Time, cfg Config) []Change {
	var out []Change
	state := Unknown
	set := func(at time.Time, to State) {
		if to != state && at.After(start) && at.Before(end) {
			out = append(out, Change{At: at, To: to})
			state = to
		}
	}
	var lastAlive time.Time
	gapCheck := func(now time.Time) {
		if state == Online && now.Sub(lastAlive) > cfg.OfflineAfter {
			set(lastAlive.Add(cfg.OfflineAfter), Offline)
		}
		if state == ShuttingDown && now.Sub(lastAlive) > cfg.ShutdownWindow {
			set(lastAlive.Add(cfg.ShutdownWindow), Offline)
		}
	}
	for _, p := range points {
		if p.At.Before(start) || p.At.After(end) {
			continue
		}
		gapCheck(p.At)
		switch p.Event {
		case "heartbeat":
			set(p.At, Online)
		case "willSleep":
			set(p.At, Sleeping)
		case "willPowerOff", "willRestart":
			set(p.At, ShuttingDown)
		}
		lastAlive = p.At
	}
	if !lastAlive.IsZero() {
		gapCheck(end)
	}
	return out
}
