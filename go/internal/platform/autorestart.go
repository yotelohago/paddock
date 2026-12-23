package platform

import (
	"bufio"
	"bytes"
	"os"
	"strings"
)

// Start up automatically after a power failure (SPEC §31): macOS's pmset
// autorestart on desktop Macs. On Windows and Linux it's the firmware's
// "Restore on AC power loss", which the OS can't change, except boards that
// start whenever they get power.

// ParsePmsetAutoRestart reads `pmset -g`'s "autorestart" line (found false
// when the Mac doesn't list it).
func ParsePmsetAutoRestart(out string) (on, found bool) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "autorestart" {
			return f[1] == "1", true
		}
	}
	return false, false
}

// PmsetCanAutoRestart: `pmset -g cap` lists autorestart (desktop Macs; laptops don't).
func PmsetCanAutoRestart(out string) bool {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "autorestart" {
			return true
		}
	}
	return false
}

// deviceTreeModels: where Linux exposes a device-tree board's model.
var deviceTreeModels = []string{"/proc/device-tree/model", "/sys/firmware/devicetree/base/model"}

// BoardModel is the device tree's model ("Raspberry Pi 4 Model B Rev 1.4"),
// "" on machines without one (PCs, Macs, Windows).
func BoardModel() string {
	for _, p := range deviceTreeModels {
		if b, err := os.ReadFile(p); err == nil {
			if m := strings.TrimSpace(string(bytes.TrimRight(b, "\x00"))); m != "" {
				return m
			}
		}
	}
	return ""
}

// alwaysOnBoards: single-board computers known to start whenever they get
// power (no battery, no power-on setting). Deliberately short: a board not
// listed reports "set in the firmware" rather than a guess.
var alwaysOnBoards = []string{"Raspberry Pi", "Orange Pi", "BeagleBone", "Radxa ROCK", "Libre Computer"}

// AlwaysOnBoard: a device-tree model from alwaysOnBoards.
func AlwaysOnBoard(model string) bool {
	for _, b := range alwaysOnBoards {
		if strings.Contains(model, b) {
			return true
		}
	}
	return false
}
