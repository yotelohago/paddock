package protocol

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParseNoSleepArgs(t *testing.T) {
	now := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	ok := map[string]NoSleepArgs{
		`{"enabled":false}`:                          {},
		`{"enabled":false,"display":true}`:           {},
		`{"enabled":true}`:                           {Enabled: true},
		`{"enabled":true,"display":true,"lid":true}`: {Enabled: true, Display: true, Lid: true},
	}
	for in, want := range ok {
		got, err := ParseNoSleepArgs(json.RawMessage(in), now)
		if err != nil || got.Enabled != want.Enabled || got.Display != want.Display || got.Lid != want.Lid || got.Until != nil {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	got, err := ParseNoSleepArgs(json.RawMessage(`{"enabled":true,"until":"2026-01-02T18:00:00+02:00"}`), now)
	if err != nil || got.Until == nil || !got.Until.Equal(time.Date(2026, 1, 2, 16, 0, 0, 0, time.UTC)) || got.Until.Location() != time.UTC {
		t.Fatalf("until: %+v %v", got, err)
	}
	for _, bad := range []string{
		`{"enabled":true,"until":"2026-01-02T09:00:00Z"}`, // passed
		`{"enabled":true,"until":"2027-06-01T00:00:00Z"}`, // over a year
		`{"enabled":true,"extra":1}`,                      // unknown field
		`not json`,
	} {
		if _, err := ParseNoSleepArgs(json.RawMessage(bad), now); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
