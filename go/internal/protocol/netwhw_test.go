package protocol

import (
	"bytes"
	"testing"
)

func TestParseMAC(t *testing.T) {
	good := map[string]string{
		"a4:fc:14:00:00:02":   "a4:fc:14:00:00:02",
		"A4-FC-14-00-00-02":   "a4:fc:14:00:00:02",
		" 02:00:5e:10:00:01 ": "02:00:5e:10:00:01",
	}
	for in, want := range good {
		m, err := ParseMAC(in)
		if err != nil || m.String() != want {
			t.Errorf("ParseMAC(%q) = %v, %v; want %s", in, m, err, want)
		}
	}
	for _, in := range []string{"", "a4:fc:14:00:00", "a4:fc:14:00:00:02:03", "a4fc.1400.0002", "a4:fc-14:00:00:02",
		"g4:fc:14:00:00:02", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "a4:fc:14:00:00:0 ", "a4:fc:14:00:00:2;"} {
		if _, err := ParseMAC(in); err == nil {
			t.Errorf("ParseMAC(%q) accepted", in)
		}
	}
}

func TestMagicPacket(t *testing.T) {
	m, _ := ParseMAC("a4:fc:14:00:00:02")
	p := MagicPacket(m)
	if len(p) != 102 {
		t.Fatalf("len = %d", len(p))
	}
	if !bytes.Equal(p[:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("header %x", p[:6])
	}
	for i := range 16 {
		if !bytes.Equal(p[6+i*6:12+i*6], m) {
			t.Fatalf("repetition %d = %x", i, p[6+i*6:12+i*6])
		}
	}
}

func TestBroadcastOf(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.21/24": "192.0.2.255", "198.51.100.10/22": "198.51.103.255", "10.1.2.3/8": "10.255.255.255", "192.0.2.9/30": "192.0.2.11"} {
		b, err := BroadcastOf(in)
		if err != nil || b.String() != want {
			t.Errorf("BroadcastOf(%s) = %v, %v; want %s", in, b, err, want)
		}
	}
	for _, in := range []string{"192.0.2.1/31", "192.0.2.1/32", "2001:db8::1/64", "nope"} {
		if _, err := BroadcastOf(in); err == nil {
			t.Errorf("BroadcastOf(%s) accepted", in)
		}
	}
}

func TestValidateWakeOnLan(t *testing.T) {
	local := []string{"192.0.2.21/24", "198.51.100.10/24"}
	ok := []WakeOnLanArgs{
		{MAC: "a4:fc:14:00:00:02", Broadcast: "192.0.2.255"},
		{MAC: "a4:fc:14:00:00:02", Broadcast: "198.51.100.255", Port: 7},
		{MAC: "a4:fc:14:00:00:02", Broadcast: "255.255.255.255", Port: 9},
	}
	for _, a := range ok {
		if _, _, port, err := ValidateWakeOnLan(a, local); err != nil || (port != 9 && port != 7) {
			t.Errorf("%+v refused: %v", a, err)
		}
	}
	bad := []WakeOnLanArgs{
		{MAC: "zz:fc:14:00:00:02", Broadcast: "192.0.2.255"},
		{MAC: "a4:fc:14:00:00:02", Broadcast: "192.0.2.21"},    // a host, not a broadcast
		{MAC: "a4:fc:14:00:00:02", Broadcast: "203.0.113.255"}, // someone else's network
		{MAC: "a4:fc:14:00:00:02", Broadcast: "192.0.2.255", Port: 22},
		{MAC: "a4:fc:14:00:00:02", Broadcast: "ff02::1"},
	}
	for _, a := range bad {
		if _, _, _, err := ValidateWakeOnLan(a, local); err == nil {
			t.Errorf("%+v accepted", a)
		}
	}
}
