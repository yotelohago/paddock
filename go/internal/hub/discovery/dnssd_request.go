package discovery

// Request building for the Windows DNS-SD API (dnsapi.dll). It has no Windows
// imports so it is unit-tested on every OS; discovery_windows.go makes the calls.

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// windns.h constants.
const (
	dnsQueryRequestVersion1 = 1    // DNS_QUERY_REQUEST_VERSION1
	dnsRequestPending       = 9506 // DNS_REQUEST_PENDING
)

// dnsServiceRegisterRequest mirrors DNS_SERVICE_REGISTER_REQUEST (windns.h).
// Every pointer field is a uintptr holding non-Go memory (or a callback / an
// integer context), so the struct holds no Go pointers and can be pinned and
// handed to the OS for the lifetime of the registration.
type dnsServiceRegisterRequest struct {
	Version         uint32  // ULONG, DNS_QUERY_REQUEST_VERSION1
	InterfaceIndex  uint32  // ULONG, 0 = all interfaces
	ServiceInstance uintptr // PDNS_SERVICE_INSTANCE, from DnsServiceConstructInstance
	Callback        uintptr // PDNS_SERVICE_REGISTER_COMPLETE
	QueryContext    uintptr // PVOID, an id, never a Go pointer
	Credentials     uintptr // HANDLE, not used
	UnicastEnabled  int32   // BOOL, FALSE = mDNS
}

// dnssdRegistration is what DnsServiceConstructInstance is called with.
type dnssdRegistration struct {
	Instance string // "<instance name>._paddock._tcp.local"
	Host     string // "<computer name>.local"
	Port     uint16
	Keys     []string // TXT keys, parallel to Values
	Values   []string
}

// maxLabel is the DNS label limit (bytes) for the instance name.
const maxLabel = 63

func newDNSSDRegistration(s Service, hostname string) (dnssdRegistration, error) {
	if s.Port <= 0 || s.Port > 0xFFFF {
		return dnssdRegistration{}, fmt.Errorf("invalid port %d", s.Port)
	}
	host := mdnsHostName(hostname)
	if host == "" {
		return dnssdRegistration{}, errors.New("no host name")
	}
	if s.Name == "" {
		return dnssdRegistration{}, errors.New("no instance name")
	}
	r := dnssdRegistration{
		Instance: truncateUTF8(windowsLabel(s.Name), maxLabel) + "." + ServiceType + ".local",
		Host:     host + ".local",
		Port:     uint16(s.Port),
	}
	for _, e := range s.TXT() {
		k, v, _ := strings.Cut(e, "=")
		r.Keys = append(r.Keys, k)
		r.Values = append(r.Values, v)
	}
	return r, nil
}

// windowsLabel keeps a hub's own name (which may hold a "." or "\") one
// label of the full service name Windows is given: DnsServiceConstructInstance
// takes "<instance>._paddock._tcp.local" and separates labels at dots, so
// they become look-alikes (U+2024 one dot leader, U+2216 set minus). macOS
// and Avahi take the instance name on its own and announce it as it is.
func windowsLabel(s string) string {
	return strings.NewReplacer(".", "\u2024", "\\", "\u2216").Replace(s)
}

// mdnsHostName reduces a host name ("MINI-01", "mini-01.local",
// "mini-01.corp.example.com") to its first label.
func mdnsHostName(h string) string {
	h = strings.TrimSuffix(strings.TrimSpace(h), ".")
	first, _, _ := strings.Cut(h, ".")
	return first
}

// truncateUTF8 shortens s to at most n bytes without splitting a rune.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// utf16z encodes s as a NUL-terminated UTF-16 string (what windows.UTF16FromString
// does), refusing embedded NULs.
func utf16z(s string) ([]uint16, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return nil, fmt.Errorf("string contains NUL: %q", s)
	}
	return append(utf16.Encode([]rune(s)), 0), nil
}
