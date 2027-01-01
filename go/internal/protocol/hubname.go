package protocol

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The hub's own name (SPEC §9): saved in hub settings, so every device that
// manages the hub shows the same name instead of the one it picked from the
// hub's address when it paired. Without a name each device keeps its own.

const (
	// TypeHubChanged (hub -> admin): the hub's name changed. Every approved
	// device gets it, whatever its role; devices waiting for approval don't.
	TypeHubChanged = "hub.changed"

	// HubNameMaxLength is the longest name the hub keeps, in Unicode code
	// points (what JSON Schema's maxLength counts).
	HubNameMaxLength = 64
)

// HubChanged is the hub.changed event.
type HubChanged struct {
	// Name is the hub's name now; "" when it has none.
	Name string `json:"name"`
}

// CleanHubName is the name as the hub keeps it: line breaks, tabs and other
// control characters become spaces (a paste can carry them), then spaces at
// either end go. The same rule as a machine's name in the apps (AppCore
// MachineEdit.cleanName). "" means no name.
func CleanHubName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
	return strings.TrimFunc(s, func(r rune) bool { return unicode.In(r, unicode.Zs) })
}

// HubName is the saved name ("" without one).
func (h HubSettings) HubName() string {
	if h.Name == nil {
		return ""
	}
	return *h.Name
}

func validHubName(name string) error {
	if n := utf8.RuneCountInString(name); n > HubNameMaxLength {
		return fmt.Errorf("the hub's name can be at most %d characters (got %d)", HubNameMaxLength, n)
	}
	if name != CleanHubName(name) {
		return fmt.Errorf("the hub's name can't start or end with spaces or contain control characters")
	}
	return nil
}
