package discovery

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
	"unsafe"
)

func TestDNSSDRegistration(t *testing.T) {
	s, _ := FromListen(":8443", "hub_1", "9f3a12bc0000000000000000000000000000000000000000000000000000beef", "MINI-01")
	r, err := newDNSSDRegistration(s, "MINI-01")
	if err != nil {
		t.Fatal(err)
	}
	want := dnssdRegistration{
		Instance: "Paddock hub on MINI-01._paddock._tcp.local",
		Host:     "MINI-01.local",
		Port:     8443,
		Keys:     []string{"v", "id", "fp", "tls"},
		Values:   []string{"1", "hub_1", "9f3a12bc0000000000000000000000000000000000000000000000000000beef", "1"},
	}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("got %+v\nwant %+v", r, want)
	}

	// Without TLS: two entries; a value may itself contain '='.
	s2 := Service{Name: "Paddock hub on pc", Port: 8080, HubID: "a=b"}
	r2, err := newDNSSDRegistration(s2, "pc.corp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Host != "pc.local" || !reflect.DeepEqual(r2.Keys, []string{"v", "id"}) || !reflect.DeepEqual(r2.Values, []string{"1", "a=b"}) {
		t.Fatalf("%+v", r2)
	}
	if r3, _ := newDNSSDRegistration(s2, "pc.local."); r3.Host != "pc.local" {
		t.Fatalf("%q", r3.Host)
	}

	for _, bad := range []struct {
		s    Service
		host string
	}{
		{Service{Name: "x", Port: 0}, "pc"},
		{Service{Name: "x", Port: 70000}, "pc"},
		{Service{Name: "x", Port: 80}, ""},
		{Service{Name: "", Port: 80}, "pc"},
	} {
		if _, err := newDNSSDRegistration(bad.s, bad.host); err == nil {
			t.Errorf("accepted %+v host %q", bad.s, bad.host)
		}
	}
}

func TestDNSSDInstanceLabelLimit(t *testing.T) {
	long := "Paddock hub on " + strings.Repeat("é", 40) // 15 + 80 bytes
	r, err := newDNSSDRegistration(Service{Name: long, Port: 80, HubID: "h"}, "pc")
	if err != nil {
		t.Fatal(err)
	}
	label := strings.TrimSuffix(r.Instance, "."+ServiceType+".local")
	if len(label) > maxLabel || !strings.HasPrefix(long, label) || len(label) != 63 { // 15 + 24 two-byte runes
		t.Fatalf("%d bytes: %q", len(label), label)
	}
}

// A hub's own name may hold a dot or a backslash: it stays one label of the
// full name Windows parses (look-alikes), and within 63 bytes after that.
func TestDNSSDInstanceFromAHubName(t *testing.T) {
	r, err := newDNSSDRegistration(Service{Name: InstanceName(`Lab 2.0 \ rack`, "pc"), Port: 80, HubID: "h"}, "pc")
	if err != nil {
		t.Fatal(err)
	}
	if want := "Lab 2\u20240 \u2216 rack._paddock._tcp.local"; r.Instance != want {
		t.Fatalf("%q, want %q", r.Instance, want)
	}
	r, _ = newDNSSDRegistration(Service{Name: InstanceName(strings.Repeat("a.", 31), "pc"), Port: 80, HubID: "h"}, "pc")
	label := strings.TrimSuffix(r.Instance, "."+ServiceType+".local")
	if len(label) > maxLabel || strings.Contains(label, ".") || !utf8.ValidString(label) {
		t.Fatalf("%d bytes: %q", len(label), label)
	}
}

func TestUTF16Z(t *testing.T) {
	got, err := utf16z("hé𝄞")
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{'h', 0xE9, 0xD834, 0xDD1E, 0}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%x", got)
	}
	if got, _ := utf16z(""); !reflect.DeepEqual(got, []uint16{0}) {
		t.Fatalf("%x", got)
	}
	if _, err := utf16z("a\x00b"); err == nil {
		t.Fatal("embedded NUL accepted")
	}
}

// DNS_SERVICE_REGISTER_REQUEST on 64-bit Windows (amd64, arm64): two ULONGs,
// four 8-byte pointers/handles, a BOOL, padded to 48 bytes.
func TestRegisterRequestLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout checked for 64-bit targets")
	}
	var r dnsServiceRegisterRequest
	offsets := []uintptr{
		unsafe.Offsetof(r.Version), unsafe.Offsetof(r.InterfaceIndex), unsafe.Offsetof(r.ServiceInstance),
		unsafe.Offsetof(r.Callback), unsafe.Offsetof(r.QueryContext), unsafe.Offsetof(r.Credentials),
		unsafe.Offsetof(r.UnicastEnabled),
	}
	if want := []uintptr{0, 4, 8, 16, 24, 32, 40}; !reflect.DeepEqual(offsets, want) || unsafe.Sizeof(r) != 48 {
		t.Fatalf("offsets %v size %d", offsets, unsafe.Sizeof(r))
	}
}
