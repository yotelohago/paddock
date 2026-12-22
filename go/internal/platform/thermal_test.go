package platform

import (
	"encoding/binary"
	"math"
	"testing"
	"testing/fstest"
)

func TestDecodeSMC(t *testing.T) {
	f := make([]byte, 4)
	binary.LittleEndian.PutUint32(f, math.Float32bits(47.25))
	cases := []struct {
		typ  string
		b    []byte
		want float64
	}{
		{"flt ", f, 47.25},
		{"sp78", []byte{0x2f, 0x40}, 47.25}, // 47 + 64/256
		{"sp78", []byte{0xff, 0x00}, -1},    // signed
		{"fpe2", []byte{0x1c, 0xc0}, 1840},  // 7360/4
		{"fp88", []byte{0x10, 0x80}, 16.5},  // 16 + 128/256
		{"ui8 ", []byte{3}, 3},
		{"ui16", []byte{0x01, 0x00}, 256},
		{"ui32", []byte{0, 0, 0x01, 0x00}, 256},
	}
	for _, c := range cases {
		got, ok := DecodeSMC(c.typ, c.b)
		if !ok || got != c.want {
			t.Errorf("DecodeSMC(%q, %x) = %v, %v; want %v", c.typ, c.b, got, ok, c.want)
		}
	}
	for _, c := range []struct {
		typ string
		b   []byte
	}{{"flt ", []byte{1, 2}}, {"sp78", []byte{1}}, {"ch8*", []byte("abcd")}} {
		if _, ok := DecodeSMC(c.typ, c.b); ok {
			t.Errorf("DecodeSMC(%q) decoded a short or unknown value", c.typ)
		}
	}
	if fourCC(0x54703039) != "Tp09" {
		t.Errorf("fourCC = %q", fourCC(0x54703039))
	}
}

func flt(v float32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, math.Float32bits(v))
	return b
}

func TestThermalFromSMC(t *testing.T) {
	// An Apple Silicon Mac mini: float sensors, one fan; junk readings dropped.
	vals := []smcValue{
		{"Tp09", "flt ", flt(52.4)},
		{"Tp01", "flt ", flt(48.0)},
		{"Te05", "flt ", flt(44.0)},
		{"Tg05", "flt ", flt(41.5)},
		{"Tg0D", "flt ", flt(43.0)},
		{"TH0x", "flt ", flt(38.0)},
		{"Tp0Z", "flt ", flt(0)},      // absent sensor
		{"TaLP", "flt ", flt(-127.0)}, // absent sensor
		{"Tx99", "ui8 ", []byte{40}},  // not a temperature type: ignored
		{"F0Ac", "flt ", flt(1840.4)},
		{"F0Mn", "flt ", flt(1200)},
		{"F0Mx", "flt ", flt(4900)},
		{"F1Mn", "flt ", flt(1000)}, // no actual speed: no fan
	}
	th := ThermalFromSMC(vals)
	if th == nil || th.CPUTemp == nil || *th.CPUTemp != 52.4 || th.GPUTemp == nil || *th.GPUTemp != 43 {
		t.Fatalf("thermal = %+v", th)
	}
	if len(th.Sensors) != 6 || th.Sensors[0].Name != "CPU Te05" || th.Sensors[len(th.Sensors)-1].Name != "SSD TH0x" {
		t.Fatalf("sensors = %+v", th.Sensors)
	}
	if len(th.Fans) != 1 || th.Fans[0].Name != "Fan 1" || th.Fans[0].RPM != 1840 || *th.Fans[0].MinRPM != 1200 || *th.Fans[0].MaxRPM != 4900 {
		t.Fatalf("fans = %+v", th.Fans)
	}
	// Intel: sp78 temperatures, fpe2 fans.
	intel := ThermalFromSMC([]smcValue{{"TC0P", "sp78", []byte{0x3a, 0x80}}, {"TG0P", "sp78", []byte{0x30, 0}}, {"F0Ac", "fpe2", []byte{0x1c, 0xc0}}})
	if intel == nil || *intel.CPUTemp != 58.5 || *intel.GPUTemp != 48 || intel.Fans[0].RPM != 1840 {
		t.Fatalf("intel = %+v", intel)
	}
	if ThermalFromSMC(nil) != nil || ThermalFromSMC([]smcValue{{"Tp01", "flt ", flt(0)}}) != nil {
		t.Fatal("nothing readable must be nil")
	}
}

func TestThermalFromSysfs(t *testing.T) {
	fsys := fstest.MapFS{
		// Intel desktop: coretemp, an NVMe drive, a fan chip, ACPI zone.
		"hwmon/hwmon0/name":         {Data: []byte("acpitz\n")},
		"hwmon/hwmon0/temp1_input":  {Data: []byte("27800\n")},
		"hwmon/hwmon1/name":         {Data: []byte("coretemp\n")},
		"hwmon/hwmon1/temp1_label":  {Data: []byte("Package id 0\n")},
		"hwmon/hwmon1/temp1_input":  {Data: []byte("61000\n")},
		"hwmon/hwmon1/temp2_label":  {Data: []byte("Core 0\n")},
		"hwmon/hwmon1/temp2_input":  {Data: []byte("59000\n")},
		"hwmon/hwmon1/temp10_label": {Data: []byte("Core 10\n")},
		"hwmon/hwmon1/temp10_input": {Data: []byte("64000\n")},
		"hwmon/hwmon1/temp3_label":  {Data: []byte("Core 1\n")},
		"hwmon/hwmon1/temp3_input":  {Data: []byte("bogus\n")},
		"hwmon/hwmon2/name":         {Data: []byte("nvme\n")},
		"hwmon/hwmon2/temp1_label":  {Data: []byte("Composite\n")},
		"hwmon/hwmon2/temp1_input":  {Data: []byte("38850\n")},
		"hwmon/hwmon3/name":         {Data: []byte("nct6798\n")},
		"hwmon/hwmon3/fan2_input":   {Data: []byte("912\n")},
		"hwmon/hwmon3/fan2_min":     {Data: []byte("0\n")},
		"hwmon/hwmon4/name":         {Data: []byte("amdgpu\n")},
		"hwmon/hwmon4/temp1_label":  {Data: []byte("edge\n")},
		"hwmon/hwmon4/temp1_input":  {Data: []byte("45000\n")},
		// The ACPI zone is also hwmon0 ("acpitz"): not listed twice.
		"thermal/thermal_zone0/type": {Data: []byte("acpitz\n")},
		"thermal/thermal_zone0/temp": {Data: []byte("27800\n")},
		"thermal/thermal_zone1/type": {Data: []byte("x86_pkg_temp\n")},
		"thermal/thermal_zone1/temp": {Data: []byte("62000\n")},
	}
	th := ThermalFromSysfs(fsys)
	if th == nil || *th.CPUTemp != 64 || *th.GPUTemp != 45 {
		t.Fatalf("thermal = %+v", th)
	}
	names := []string{}
	for _, s := range th.Sensors {
		names = append(names, s.Name)
	}
	want := []string{"coretemp Core 0", "coretemp Core 10", "coretemp Package id 0", "x86_pkg_temp", "amdgpu edge", "acpitz temp1", "nvme Composite"}
	if len(names) != len(want) {
		t.Fatalf("sensors = %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("sensors = %v, want %v", names, want)
		}
	}
	if len(th.Fans) != 1 || th.Fans[0].Name != "Fan 2" || th.Fans[0].RPM != 912 || th.Fans[0].MinRPM != nil {
		t.Fatalf("fans = %+v", th.Fans)
	}

	// Raspberry Pi: one thermal zone, no hwmon.
	pi := ThermalFromSysfs(fstest.MapFS{
		"thermal/thermal_zone0/type": {Data: []byte("cpu-thermal\n")},
		"thermal/thermal_zone0/temp": {Data: []byte("48312\n")},
	})
	if pi == nil || *pi.CPUTemp != 48.3 || pi.Sensors[0].Name != "cpu-thermal" {
		t.Fatalf("pi = %+v", pi)
	}
	// A VM: nothing.
	if ThermalFromSysfs(fstest.MapFS{"hwmon/.keep": {}}) != nil {
		t.Fatal("no sensors must be nil")
	}
}

func TestReadThermalLive(t *testing.T) {
	th := ReadThermal() // nil on VMs, containers, Windows
	if th == nil {
		t.Skip("no readable sensors here")
	}
	t.Logf("cpu=%v gpu=%v sensors=%d fans=%+v", deref(th.CPUTemp), deref(th.GPUTemp), len(th.Sensors), th.Fans)
	for _, s := range th.Sensors {
		if !plausible(s.Celsius) {
			t.Errorf("implausible %+v", s)
		}
	}
}

func deref(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestThermalCapsPerKind(t *testing.T) {
	var vals []smcValue
	for i := range 40 {
		vals = append(vals, smcValue{fourCC(0x54700000 | uint32('A'+i)<<8 | '0'), "flt ", flt(60 + float32(i)/10)})
	}
	vals = append(vals, smcValue{"Tg05", "flt ", flt(50)}, smcValue{"TB0T", "flt ", flt(30)})
	th := ThermalFromSMC(vals)
	if len(th.Sensors) != 18 || th.Sensors[16].Name != "GPU Tg05" || th.Sensors[17].Name != "Battery TB0T" {
		t.Fatalf("sensors = %d %+v", len(th.Sensors), th.Sensors[15:])
	}
	if *th.CPUTemp != 63.9 { // the hottest of all 40, not of the 16 listed
		t.Fatalf("cpu = %v", *th.CPUTemp)
	}
}
