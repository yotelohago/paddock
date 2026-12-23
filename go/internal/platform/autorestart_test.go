package platform

import "testing"

func TestParsePmsetAutoRestart(t *testing.T) {
	desktop := `System-wide power settings:
Currently in use:
 standby              0
 Sleep On Power Button 1
 autorestart          1
 womp                 1
 sleep                0
`
	if on, found := ParsePmsetAutoRestart(desktop); !on || !found {
		t.Fatalf("desktop: %v %v", on, found)
	}
	if on, found := ParsePmsetAutoRestart("Currently in use:\n autorestart 0\n"); on || !found {
		t.Fatalf("off: %v %v", on, found)
	}
	if _, found := ParsePmsetAutoRestart("Currently in use:\n sleep 1\n"); found {
		t.Fatal("laptop has no autorestart line")
	}
	capDesktop := "Capabilities for AC Power:\n displaysleep\n disksleep\n sleep\n womp\n autorestart\n standby\n"
	capLaptop := "Capabilities for AC Power:\n displaysleep\n disksleep\n sleep\n womp\n standby\n powernap\n"
	if !PmsetCanAutoRestart(capDesktop) || PmsetCanAutoRestart(capLaptop) {
		t.Fatal("cap")
	}
}

func TestAlwaysOnBoard(t *testing.T) {
	for _, m := range []string{"Raspberry Pi 4 Model B Rev 1.4", "Raspberry Pi 5 Model B Rev 1.0", "Raspberry Pi Compute Module 4 Rev 1.0",
		"Xunlong Orange Pi PC", "TI AM335x BeagleBone Black", "Radxa ROCK 5B", "Libre Computer AML-S905X-CC"} {
		if !AlwaysOnBoard(m) {
			t.Errorf("%q should always start", m)
		}
	}
	for _, m := range []string{"", "Pine64 Pinebook Pro", "Apple MacBook Air (M1, 2020)", "linux,dummy-virt", "QEMU Virtual Machine"} {
		if AlwaysOnBoard(m) {
			t.Errorf("%q is not known to always start", m)
		}
	}
}
