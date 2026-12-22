package protocol

import (
	"fmt"
	"time"
)

// Service monitoring (SPEC C1): watching a service is an alarm rule on the
// "service" metric. The agent lists the machine's services in its inventory
// (for the rule editor's picker) and reports the state of the services the
// hub asks it to watch in every heartbeat.

// TypeWatch (hub → agent): the services to report in heartbeats. Sent after
// welcome and whenever the machine's service rules change.
const TypeWatch = "watch"

// Service states.
const (
	ServiceRunning       = "running"
	ServiceStarting      = "starting"
	ServiceStopping      = "stopping"
	ServiceStopped       = "stopped"
	ServiceFailed        = "failed"
	ServiceNotResponding = "notResponding" // running, but its process used no CPU for the rule's stall time
	ServiceRemoved       = "removed"       // no such service (any more)
	// ServiceRestarted is not a state but a rule option: fire when the
	// service's process changed (it restarted) in the last RestartHoldSec.
	ServiceRestarted = "restarted"
)

// RestartHoldSec is how long a "restarted" condition stays true, so a quick
// restart is still noticed.
const RestartHoldSec = 5 * 60

// ServiceRuleStates are the states a service rule can fire on.
var ServiceRuleStates = []string{ServiceStopped, ServiceFailed, ServiceNotResponding, ServiceRemoved, ServiceStarting, ServiceStopping, ServiceRestarted}

// ServiceInfo is one entry of the inventory's service list.
type ServiceInfo struct {
	Name        string `json:"name"` // what rules refer to: Windows service name, systemd unit, launchd label, OpenRC service
	DisplayName string `json:"displayName,omitempty"`
	State       string `json:"state"`
}

// ServiceState is a watched service's state in a heartbeat.
type ServiceState struct {
	Name  string `json:"name"`
	State string `json:"state"`
	PID   int    `json:"pid,omitempty"`
	// RestartedAt is when the agent last saw its process change while it was
	// watching (a restart, by itself or by someone).
	RestartedAt *time.Time `json:"restartedAt,omitempty"`
	// IdleSec is how long its process has used no CPU (only with a stall time).
	IdleSec int64 `json:"idleSec,omitempty"`
}

// WatchService asks the agent to watch one service.
type WatchService struct {
	Name string `json:"name"`
	// StallSec > 0: report notResponding when the process used no CPU for this long.
	StallSec int `json:"stallSec,omitempty"`
}

// Watch is the TypeWatch payload.
type Watch struct {
	// PublicIP: look up the public IP and location (hub setting
	// PublicIPLookup); false: don't, and drop what an earlier lookup found.
	PublicIP bool           `json:"publicIP,omitempty"`
	Services []WatchService `json:"services"`
	Files    []WatchFile    `json:"files,omitempty"`
	Ports    []WatchPort    `json:"ports,omitempty"`
}

// ValidServiceName accepts the characters service names use on every OS
// (systemd units have @ . - _ \ ; Windows names may have spaces). The name
// only ever reaches OS APIs or tools as one argument, never a shell.
func ValidServiceName(s string) error {
	if s == "" || len(s) > 256 {
		return fmt.Errorf("service name must be 1–256 characters")
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '-' || r == '_' || r == '@' || r == ':' || r == ' ' || r == '\\' || r == '$' || r == '+'
		if !ok {
			return fmt.Errorf("service name has an unexpected character %q", r)
		}
	}
	if s[0] == '-' || s[0] == ' ' {
		return fmt.Errorf("service name can't start with %q", s[0])
	}
	return nil
}

// MaxStallSec bounds a service rule's "no CPU for" time.
const MaxStallSec = 24 * 3600
