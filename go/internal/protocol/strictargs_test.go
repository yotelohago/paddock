package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDecodeArgs(t *testing.T) {
	type inner struct {
		Image string   `json:"image"`
		Ports []string `json:"ports,omitempty"`
	}
	type args struct {
		Labels []string   `json:"labels"`
		All    bool       `json:"all"`
		Until  *time.Time `json:"until,omitempty"`
		Run    *inner     `json:"run,omitempty"`
		Many   []inner    `json:"many,omitempty"`
	}
	var a args
	if err := DecodeArgs(json.RawMessage(`{"labels":["openssl"],"all":false,"until":"2026-12-24T10:00:00Z","run":{"image":"nginx"},"many":[{"image":"a"}]}`), &a); err != nil ||
		a.Labels[0] != "openssl" || a.Until == nil || a.Run.Image != "nginx" || a.Many[0].Image != "a" {
		t.Fatalf("%v %+v", err, a)
	}
	for _, empty := range []string{"", " ", "null", "{}"} {
		if err := DecodeArgs(json.RawMessage(empty), &args{}); err != nil {
			t.Fatalf("empty args %q: %v", empty, err)
		}
	}
	for name, raw := range map[string]string{
		"case variant":        `{"Labels":["-oDPkg::Pre-Invoke=x"]}`,
		"both spellings":      `{"labels":["openssl"],"LABELS":["-x"]}`,
		"unicode fold":        `{"labelſ":["x"]}`, // ſ folds to s in encoding/json
		"twice":               `{"labels":["openssl"],"labels":["-x"]}`,
		"unknown":             `{"labels":[],"extra":1}`,
		"nested case variant": `{"run":{"Image":"evil"}}`,
		"nested twice":        `{"run":{"image":"a","image":"b"}}`,
		"in an array":         `{"many":[{"image":"a"},{"IMAGE":"b"}]}`,
		"trailing data":       `{"all":true} {"all":false}`,
		"not an object":       `["labels"]`,
	} {
		var a args
		if err := DecodeArgs(json.RawMessage(raw), &a); err == nil {
			t.Errorf("%s: accepted %s as %+v", name, raw, a)
		}
	}
	err := DecodeArgs(json.RawMessage(`{"Labels":[]}`), &args{})
	if err == nil || !strings.Contains(err.Error(), `"labels"`) {
		t.Fatalf("the message names the field: %v", err)
	}
}

// The protocol's own parsers read args the same way.
func TestParsersDecodeArgsStrictly(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if _, err := ParseNoSleepArgs(json.RawMessage(`{"enabled":true,"Enabled":false}`), now); err == nil {
		t.Error("noSleep: case variant accepted")
	}
	if _, err := ParsePowerSettingsArgs(json.RawMessage(`{"autoRestart":true,"autoRestart":false}`)); err == nil {
		t.Error("powerSettings: key twice accepted")
	}
	if _, err := ParseContainerArgs(json.RawMessage(`{"engine":"docker","action":"run","run":{"image":"nginx","Image":"evil"}}`)); err == nil {
		t.Error("container: nested case variant accepted")
	}
	if _, err := ParseUpdateAgentArgs(json.RawMessage(`{"Version":"v9.9.9"}`), ""); err == nil {
		t.Error("updateAgent: case variant accepted")
	}
}
