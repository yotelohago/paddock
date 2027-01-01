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
	"sync"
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
	return Service{Name: InstanceName("", hostname), Port: port, HubID: hubID, Fingerprint: fingerprint, LocalOnly: local}, true
}

// InstanceName is the name the hub is announced under: its own name (hub
// settings, SPEC §9) when it has one, else "Paddock hub on <host>". At most
// 63 bytes, a DNS label, cut between characters.
func InstanceName(hubName, hostname string) string {
	name := strings.TrimSpace(hubName)
	if name == "" {
		name = "Paddock hub on " + strings.TrimSuffix(hostname, ".local")
	}
	return strings.TrimSpace(truncateUTF8(name, maxLabel))
}

// Announce publishes the service until ctx is done. It returns an error if the
// platform mDNS service is unavailable (the hub keeps running without it).
func Announce(ctx context.Context, s Service) error { return announce(ctx, s) }

// Announcer keeps the hub announced under its current name: after
// SetHubName it withdraws the announcement and publishes it again under the
// new name, with no restart. Clients browsing see the old name go and the
// new one come.
type Announcer struct {
	service  Service
	hostname string
	// announce publishes s until ctx is done (Announce; tests pass a fake).
	announce func(ctx context.Context, s Service) error

	mu      sync.Mutex
	hubName string
	wake    chan struct{}
}

// NewAnnouncer announces s (its Name replaced by InstanceName) through the
// OS's mDNS service.
func NewAnnouncer(s Service, hostname, hubName string) *Announcer {
	return newAnnouncer(s, hostname, hubName, Announce)
}

func newAnnouncer(s Service, hostname, hubName string, announce func(context.Context, Service) error) *Announcer {
	return &Announcer{service: s, hostname: hostname, announce: announce, hubName: hubName, wake: make(chan struct{}, 1)}
}

// SetHubName is called when the hub's name changes ("" without one).
func (a *Announcer) SetHubName(name string) {
	a.mu.Lock()
	a.hubName = name
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// current is the service as it should be announced now.
func (a *Announcer) current() Service {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.service
	s.Name = InstanceName(a.hubName, a.hostname)
	return s
}

// Run announces until ctx is done. A rename that changes the instance name
// withdraws the old announcement (announce returns) before the new one is
// made. When the platform can't announce, it says so once and tries again
// only after a rename.
func (a *Announcer) Run(ctx context.Context) {
	for {
		s := a.current()
		actx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- a.announce(actx, s) }()
		renamed := false
		var err error
	wait:
		for {
			select {
			case <-ctx.Done():
				cancel()
				<-done
				return
			case err = <-done:
				break wait
			case <-a.wake:
				if a.current().Name == s.Name {
					continue
				}
				cancel()
				<-done
				renamed = true
				break wait
			}
		}
		cancel()
		if renamed {
			continue
		}
		if err != nil {
			slog.Info("not announcing the hub via Bonjour/mDNS", "reason", err)
		}
		// The announcement ended by itself: wait for a rename to try again.
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		}
	}
}

func announced(s Service) {
	slog.Info("announcing hub via Bonjour/mDNS", "service", ServiceType, "name", s.Name, "localOnly", s.LocalOnly)
}
