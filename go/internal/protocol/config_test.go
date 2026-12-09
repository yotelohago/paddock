package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestLimitsMatchSchema keeps Go validation in lockstep with the JSON Schemas
// that also drive the admin app's settings forms.
func TestLimitsMatchSchema(t *testing.T) {
	for file, limits := range map[string]map[string]Limit{
		"agentConfig.schema.json": AgentConfigLimits,
		"hubSettings.schema.json": HubSettingsLimits,
	} {
		raw, err := os.ReadFile(filepath.Join("../../../protocol/schema", file))
		if err != nil {
			t.Fatal(err)
		}
		var sch struct {
			Properties map[string]struct {
				Type    string `json:"type"`
				Minimum *int   `json:"minimum"`
				Maximum *int   `json:"maximum"`
				Default any    `json:"default"`
			} `json:"properties"`
		}
		json.Unmarshal(raw, &sch)
		seen := 0
		for name, p := range sch.Properties {
			if p.Type != "integer" {
				continue
			}
			seen++
			l, ok := limits[name]
			if !ok || p.Minimum == nil || p.Maximum == nil || *p.Minimum != l.Min || *p.Maximum != l.Max || int(p.Default.(float64)) != l.Default {
				t.Errorf("%s %s: schema min=%v max=%v default=%v, Go %+v", file, name, p.Minimum, p.Maximum, p.Default, l)
			}
		}
		if seen != len(limits) {
			t.Errorf("%s: %d integer fields in schema, %d in Go", file, seen, len(limits))
		}
	}
	if err := DefaultAgentConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	if err := DefaultHubSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := DefaultHubSettings()
	bad.OfflineAfterSec = bad.UnresponsiveAfterSec
	if bad.Validate() == nil {
		t.Fatal("offline <= unresponsive accepted")
	}
}
