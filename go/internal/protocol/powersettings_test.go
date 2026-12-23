package protocol

import (
	"encoding/json"
	"testing"
)

func TestParsePowerSettingsArgs(t *testing.T) {
	for in, want := range map[string]bool{`{"autoRestart":true}`: true, `{"autoRestart":false}`: false} {
		got, err := ParsePowerSettingsArgs(json.RawMessage(in))
		if err != nil || got.AutoRestart != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{`{}`, `{"autoRestart":null}`, `{"autoRestart":"yes"}`, `{"autoRestart":true,"extra":1}`, `not json`} {
		if _, err := ParsePowerSettingsArgs(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
