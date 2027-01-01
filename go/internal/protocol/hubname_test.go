package protocol

import (
	"strings"
	"testing"
)

// The hub cleans a name as the apps do (AppCore MachineEdit.cleanName, the
// Kotlin core's port): control characters and line or paragraph separators
// become spaces, then spaces at either end go.
func TestCleanHubName(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"   ":                    "",
		"  Home Lab  ":           "Home Lab",
		"rack\n3\tleft":          "rack 3 left",
		"\u2028lab\u2029\r\n":    "lab",
		"\u00a0mini\u3000":       "mini",
		"a  b 🐎":                 "a  b 🐎",
		"\u0085x\u0007":          "x",
		"Zoë’s Mac":              "Zoë’s Mac",
		"\u200bzero width\u200b": "\u200bzero width\u200b", // a format character, not a space
	} {
		if got := CleanHubName(in); got != want {
			t.Errorf("CleanHubName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHubSettingsValidatesTheName(t *testing.T) {
	h := DefaultHubSettings()
	for name, ok := range map[string]bool{
		"":                                      true,
		"Home Lab":                              true,
		strings.Repeat("🐎", HubNameMaxLength):   true,
		strings.Repeat("a", HubNameMaxLength+1): false,
		" Home":                                 false,
		"Home\nLab":                             false,
	} {
		n := name
		h.Name = &n
		if err := h.Validate(); (err == nil) != ok {
			t.Errorf("Validate(name %q) = %v", name, err)
		}
	}
}
