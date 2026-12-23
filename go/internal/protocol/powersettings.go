package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Power settings: persistent machine settings an admin changes, unlike a
// No Sleep session, which ends. autoRestart is "start up automatically
// after a power failure": macOS's pmset autorestart on desktop Macs; on
// Windows and Linux it is the firmware's "Restore on AC power loss", which
// the OS can't change, so agents there only report it.

// KindPowerSettings changes persistent power settings (args: PowerSettingsArgs).
const KindPowerSettings = "powerSettings"

// PowerSettingsArgs are the args of a signed powerSettings command.
type PowerSettingsArgs struct {
	// AutoRestart: start up automatically after a power failure.
	AutoRestart bool `json:"autoRestart"`
}

// ParsePowerSettingsArgs decodes and checks a powerSettings command's args:
// autoRestart is required (the admin chose on or off) and unknown fields are
// refused (the admin signed exactly these).
func ParsePowerSettingsArgs(raw json.RawMessage) (PowerSettingsArgs, error) {
	var a struct {
		AutoRestart *bool `json:"autoRestart"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return PowerSettingsArgs{}, fmt.Errorf("args: %v", err)
	}
	if a.AutoRestart == nil {
		return PowerSettingsArgs{}, errors.New("args.autoRestart is required")
	}
	return PowerSettingsArgs{AutoRestart: *a.AutoRestart}, nil
}

// AutoRestartStatus is the heartbeat's noSleep.autoRestart: whether the
// machine starts by itself when power comes back, and whether this agent
// can change that.
type AutoRestartStatus struct {
	// Supported: a powerSettings command can change it here.
	Supported bool `json:"supported"`
	// On: the machine starts when power returns (false where unknown).
	On bool `json:"on"`
	// Reason: why it can't be changed (AutoRestart* or an error's text).
	Reason string `json:"reason,omitempty"`
}

// AutoRestartStatus.Reason values (anything else is an error's text).
const (
	// AutoRestartFirmware: set in the BIOS/UEFI (Restore on AC power loss); On unknown.
	AutoRestartFirmware = "firmware"
	// AutoRestartAlways: the board starts whenever it gets power (Raspberry
	// Pi and most single-board computers); On is true.
	AutoRestartAlways = "always"
	// AutoRestartNotSupported: this machine has no such setting (Mac laptops, containers).
	AutoRestartNotSupported = "notSupported"
	// AutoRestartReadOnly: a read-only agent; On is read where it can be.
	AutoRestartReadOnly = "readOnly"
)
