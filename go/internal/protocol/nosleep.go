package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// No Sleep: an admin keeps a machine from sleeping (or powering off) when
// it's idle. The agent holds the OS's own "stay awake" request while the
// session lasts: an IOKit power assertion on macOS, a systemd-logind
// inhibitor on Linux, a power request on Windows. Nothing outlives the agent
// except macOS's lid setting, which the agent restores (see the agent).

// KindNoSleep starts, changes or ends a machine's No Sleep session
// (args: NoSleepArgs).
const KindNoSleep = "noSleep"

// MaxNoSleepDuration: the furthest "until" may be (longer: indefinitely).
const MaxNoSleepDuration = 366 * 24 * time.Hour

// NoSleepArgs are the args of a signed noSleep command.
type NoSleepArgs struct {
	// Enabled false ends the session (the other fields are ignored).
	Enabled bool `json:"enabled"`
	// Until: when the session ends by itself; absent: until turned off.
	Until *time.Time `json:"until,omitempty"`
	// Display keeps the display on too (macOS, Windows).
	Display bool `json:"display,omitempty"`
	// Lid keeps a laptop awake with its lid closed (macOS, Linux).
	Lid bool `json:"lid,omitempty"`
}

// ParseNoSleepArgs decodes and checks a noSleep command's args (unknown
// fields refused: the admin signed exactly these).
func ParseNoSleepArgs(raw json.RawMessage, now time.Time) (NoSleepArgs, error) {
	var a NoSleepArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("args: %v", err)
	}
	if !a.Enabled {
		return NoSleepArgs{}, nil
	}
	if a.Until != nil {
		switch {
		case !a.Until.After(now):
			return a, fmt.Errorf("args.until %s has already passed", a.Until.Format(time.RFC3339))
		case a.Until.Sub(now) > MaxNoSleepDuration:
			return a, fmt.Errorf("args.until is more than a year away: leave it out to keep the machine awake until turned off")
		}
		u := a.Until.UTC()
		a.Until = &u
	}
	return a, nil
}

// NoSleepStatus is a heartbeat's (and so a machine view's) No Sleep state.
// Agents that can't do it say so (Supported false, Reason); older agents
// omit it.
type NoSleepStatus struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
	// Active: the agent holds the OS's stay-awake request now.
	Active  bool       `json:"active"`
	Until   *time.Time `json:"until,omitempty"`
	Display bool       `json:"display,omitempty"`
	Lid     bool       `json:"lid,omitempty"`
	// Since: when the session started.
	Since *time.Time `json:"since,omitempty"`
	// Error: the session is on but the OS refused part of it (the rest holds).
	Error string `json:"error,omitempty"`
	// Options this machine can honour ("display", "lid").
	Options []string `json:"options,omitempty"`
	// SleepAfterMin: the OS's own idle-sleep timer, minutes (0: never;
	// absent: unknown). IdleAction: Linux logind's action after idling
	// (suspend, poweroff…), when set.
	SleepAfterMin *int   `json:"sleepAfterMin,omitempty"`
	IdleAction    string `json:"idleAction,omitempty"`
	// AutoRestart: start up automatically after a power failure (a
	// persistent setting, not part of the session; nil from older agents).
	AutoRestart *AutoRestartStatus `json:"autoRestart,omitempty"`
}

// NoSleepOption names for NoSleepStatus.Options.
const (
	NoSleepOptionDisplay = "display"
	NoSleepOptionLid     = "lid"
)
