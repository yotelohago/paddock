package platform

import (
	"encoding/binary"
	"math"
	"testing"
)

// smbiosStruct builds one structure: formatted area + strings.
func smbiosStruct(typ byte, formatted []byte, strs ...string) []byte {
	b := append([]byte{typ, byte(4 + len(formatted)), 0x00, 0x01}, formatted...)
	if len(strs) == 0 {
		return append(b, 0, 0)
	}
	for _, s := range strs {
		b = append(append(b, s...), 0)
	}
	return append(b, 0)
}

func TestParseRawSMBIOS(t *testing.T) {
	uuid := []byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	t1 := append([]byte{1, 2, 0, 3}, uuid...) // manufacturer=1, product=2, version=none, serial=3, uuid
	t1 = append(t1, 6, 0, 0)                  // wake-up type, SKU, family
	table := append(smbiosStruct(0, []byte{1, 0, 0, 0}, "SeaBIOS"), smbiosStruct(1, t1, "QEMU", "Standard PC (Q35 + ICH9, 2009)", "SER-123")...)
	table = append(table, smbiosStruct(3, []byte{1, 1, 0, 0, 2}, "QEMU", "7783-7084-3265-9085-8269-3286-77")...)
	table = append(table, smbiosStruct(127, nil)...)
	raw := append([]byte{0, 3, 4, 0, 0, 0, 0, 0}, table...)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(table)))

	s, err := ParseRawSMBIOS(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := SMBIOS{BiosVendor: "SeaBIOS", Manufacturer: "QEMU", Product: "Standard PC (Q35 + ICH9, 2009)", Serial: "SER-123",
		UUID: "00112233-4455-6677-8899-aabbccddeeff", ChassisAssetTag: "7783-7084-3265-9085-8269-3286-77"}
	if s != want {
		t.Fatalf("got %+v\nwant %+v", s, want)
	}
	v := ClassifyLinux(VirtFacts{SysVendor: s.Manufacturer, ProductName: s.Product, BiosVendor: s.BiosVendor, ChassisAssetTag: s.ChassisAssetTag})
	if v.Type != "vm" || *v.Technology != "qemu" || *v.Cloud != "azure" {
		t.Fatalf("classify %+v", v)
	}
}

func TestParseSMBIOSMalformedAndPlaceholders(t *testing.T) {
	for _, raw := range [][]byte{nil, {1, 2, 3}, {0, 3, 0, 0, 0xff, 0xff, 0, 0, 1, 200}} {
		ParseRawSMBIOS(raw) // must not panic
	}
	ff := make([]byte, 16)
	for i := range ff {
		ff[i] = 0xff
	}
	t1 := append([]byte{0, 0, 0, 0}, ff...)
	s := ParseSMBIOSTable(smbiosStruct(1, t1), 3)
	if s.UUID != "" {
		t.Fatalf("placeholder uuid kept: %q", s.UUID)
	}
}

func TestLoadEstimator(t *testing.T) {
	var e LoadEstimator
	e.Update(0, 0, 4, 0)
	idle, total := uint64(0), uint64(0)
	// Two of four CPUs busy for 10 minutes, sampled every 15 s: converges to 2.
	for i := 0; i < 40; i++ {
		idle += 2 * 15
		total += 4 * 15
		e.Update(idle, total, 4, 15)
	}
	if l := e.load; math.Abs(l-2) > 0.01 {
		t.Fatalf("load = %.3f, want ~2", l)
	}
	// After one minute idle, it has decayed to about 1/e.
	for i := 0; i < 4; i++ {
		idle += 4 * 15
		total += 4 * 15
		e.Update(idle, total, 4, 15)
	}
	if l := e.load; math.Abs(l-2/math.E) > 0.05 {
		t.Fatalf("load after 1 min idle = %.3f, want ~%.3f", l, 2/math.E)
	}
	// Counter reset (e.g. after resume) doesn't produce garbage.
	if l := e.Update(0, 0, 4, 15); l < 0 || l > 4 {
		t.Fatalf("after reset %.3f", l)
	}
}

func TestMemoryPressureFromLoad(t *testing.T) {
	for pct, want := range map[uint32]string{10: "normal", 84: "normal", 85: "warn", 94: "warn", 95: "critical"} {
		if got := MemoryPressureFromLoad(pct); got != want {
			t.Errorf("%d%%: %s, want %s", pct, got, want)
		}
	}
}

func TestParseWindowsUpdates(t *testing.T) {
	list := `[{"id":"a1","title":"2026-12 Cumulative Update for Windows 11 Version 24H2 for arm64-based Systems (KB5070001)","kb":"5070001","reboot":true,"recommended":true},
	{"id":"b2","title":"Windows Malicious Software Removal Tool","kb":"890830,5070002","reboot":false,"recommended":false},{"id":"","title":"junk"}]`
	ups, err := ParseWindowsUpdates([]byte(list))
	if err != nil || len(ups) != 2 || ups[0].Label != "a1" || !ups[0].RestartRequired || *ups[0].Version != "KB5070001" || *ups[1].Version != "KB890830, KB5070002" {
		t.Fatalf("%+v %v", ups, err)
	}
	one, err := ParseWindowsUpdates([]byte(`{"id":"c3","title":"Defender update","kb":"","reboot":false,"recommended":true}`))
	if err != nil || len(one) != 1 || one[0].Version != nil {
		t.Fatalf("single object: %+v %v", one, err)
	}
	for _, empty := range []string{"", "null", "[]", " \r\n"} {
		if ups, err := ParseWindowsUpdates([]byte(empty)); err != nil || len(ups) != 0 {
			t.Fatalf("%q: %v %v", empty, ups, err)
		}
	}
}
