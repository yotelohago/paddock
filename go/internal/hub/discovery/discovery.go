// Package discovery announces the hub on the local network as `_paddock._tcp`
// (SPEC §8.4) using the OS's own mDNS service: mDNSResponder on macOS (dns_sd),
// Avahi over D-Bus on Linux, the DNS-SD API in dnsapi.dll on Windows. Discovery
// is only a hint; trust comes from the pinned hub key and the pairing code.
package discovery

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"strings"
)

const ServiceType = "_paddock._tcp"

// Service describes what to announce.
type Service struct {
	Name        string // instance name, e.g. "Paddock hub on mini-01"
	Port        int
	HubID       string
	Fingerprint string // hub TLS key fingerprint ("" without TLS)
	LocalOnly   bool   // the hub listens on loopback: announce to this machine only
}

// TXT returns the TXT record entries.
func (s Service) TXT() []string {
	txt := []string{"v=1", "id=" + s.HubID}
	if s.Fingerprint != "" {
		// The whole fingerprint: it is public anyway (any client sees the
		// key), and a pairing code's pin half can't be computed from it
		// without the code's secret half, so an app can check a typed code
		// against an announced hub (auth.PinPart).
		txt = append(txt, "fp="+s.Fingerprint, "tls=1")
	}
	return txt
}

// EncodeTXT encodes entries in DNS TXT wire format (length-prefixed strings).
func EncodeTXT(entries []string) []byte {
	var b []byte
	for _, e := range entries {
		if len(e) > 255 {
			e = e[:255]
		}
		b = append(b, byte(len(e)))
		b = append(b, e...)
	}
	return b
}

// FromListen builds a Service for a listen address like ":8080" or "127.0.0.1:8080".
func FromListen(listen, hubID, fingerprint, hostname string) (Service, bool) {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return Service{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return Service{}, false
	}
	local := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		local = true
	}
	name := "Paddock hub on " + strings.TrimSuffix(hostname, ".local")
	return Service{Name: name, Port: port, HubID: hubID, Fingerprint: fingerprint, LocalOnly: local}, true
}

// Announce publishes the service until ctx is done. It returns an error if the
// platform mDNS service is unavailable (the hub keeps running without it).
func Announce(ctx context.Context, s Service) error { return announce(ctx, s) }

func announced(s Service) {
	slog.Info("announcing hub via Bonjour/mDNS", "service", ServiceType, "name", s.Name, "localOnly", s.LocalOnly)
}
