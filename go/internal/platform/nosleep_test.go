package platform

import "testing"

func TestParsePmsetSleep(t *testing.T) {
	out := `System-wide power settings:
 SleepDisabled		1
Currently in use:
 standby              1
 disksleep            10
 sleep                1 (sleep prevented by powerd, coreaudiod)
 displaysleep         5
`
	m, off := ParsePmsetSleep(out)
	if m == nil || *m != 1 || !off {
		t.Fatalf("%v %v", m, off)
	}
	m, off = ParsePmsetSleep("Currently in use:\n sleep 0\n")
	if m == nil || *m != 0 || off {
		t.Fatalf("never: %v %v", m, off)
	}
	if m, _ := ParsePmsetSleep("nothing"); m != nil {
		t.Fatal("unknown should be nil")
	}
}
