// Package hubaddr lists every address on which the hub presents its own
// pinned key (SPEC §4.3, hub addresses): agents fall back between them when
// the address they were enrolled with stops working, and the apps' Add
// Machine offers them. An address that would present another certificate
// (Tailscale HTTPS with its own key, a TLS-terminating proxy) is never
// listed: the pin is the same on every address.
package hubaddr

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Interface is one network interface of the hub's host, as the list needs it.
type Interface struct {
	Name     string
	Up       bool
	Loopback bool
	Addrs    []netip.Addr
}

// Tailnet is the hub's embedded Tailscale node while it runs and serves the
// hub's own key: its MagicDNS URL (https://<name>:<port>) and addresses.
type Tailnet struct {
	URL string
	IPs []string
}

// Inputs are what the list is computed from.
type Inputs struct {
	// Listen is PADDOCK_LISTEN (":47800", "0.0.0.0:47800", "127.0.0.1:47800", …).
	Listen string
	// TLS: the listeners present the hub's key (PADDOCK_TLS on). Without it
	// only a loopback address is listed (http:// is accepted only there).
	TLS bool
	// PublicURL is set only in public mode, whose certificate is issued for
	// the hub's own key. Not PADDOCK_PUBLIC_URL behind the user's own proxy:
	// the proxy presents its own certificate.
	PublicURL string
	// Tailnet: the embedded node, nil unless it runs and serves the hub's key.
	Tailnet *Tailnet
	// Interfaces of the host: its own Tailscale and LAN addresses.
	Interfaces []Interface
	// LANName is the host's mDNS name ("mini-01.local"), "" if unknown.
	LANName string
}

var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailnet: an address Tailscale assigns (100.64.0.0/10, fd7a:115c:a1e0::/48).
func IsTailnet(a netip.Addr) bool {
	a = a.Unmap()
	return tailnetV4.Contains(a) || tailnetV6.Contains(a)
}

// virtualPrefixes name bridges to containers and VMs on this host (Docker,
// Podman, libvirt, Kubernetes CNIs, VirtualBox, VMware, macOS's bridge for
// Internet Sharing and VMs, Hyper-V's vEthernet): their addresses are for
// guests of this host, not for the machines on its LAN.
var virtualPrefixes = []string{"docker", "br-", "veth", "virbr", "vboxnet", "vmnet", "bridge", "cni", "flannel", "cali",
	"vxlan", "podman", "lxcbr", "lxdbr", "kube", "weave", "vethernet"}

func virtualInterface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// scope is where the main listener listens.
type scope int

const (
	scopeNone     scope = iota // a host name we can't map to interfaces
	scopeAll                   // every interface ("", "::", "0.0.0.0", "*")
	scopeAllV4                 // every IPv4 interface ("0.0.0.0")
	scopeOne                   // one address
	scopeLoopback              // loopback only (127.0.0.1, ::1, localhost)
)

func listenScope(host string) (scope, netip.Addr) {
	switch strings.ToLower(host) {
	case "", "::", "*", "[::]":
		return scopeAll, netip.Addr{}
	case "0.0.0.0":
		return scopeAllV4, netip.Addr{}
	case "localhost":
		return scopeLoopback, netip.MustParseAddr("127.0.0.1")
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return scopeNone, netip.Addr{}
	}
	a = a.Unmap()
	switch {
	case a.IsUnspecified() && a.Is4():
		return scopeAllV4, netip.Addr{}
	case a.IsUnspecified():
		return scopeAll, netip.Addr{}
	case a.IsLoopback():
		return scopeLoopback, a
	}
	return scopeOne, a
}

// listens reports whether the main listener accepts connections on a.
func listens(sc scope, bound, a netip.Addr) bool {
	switch sc {
	case scopeAll:
		return true
	case scopeAllV4:
		return a.Is4()
	case scopeOne:
		return a == bound
	}
	return false
}

// addrURL is scheme://address[:port] (IPv6 in brackets); no port: the scheme's default.
func addrURL(scheme string, a netip.Addr, port string) string {
	if port == "" {
		if a.Is6() {
			return scheme + "://[" + a.String() + "]"
		}
		return scheme + "://" + a.String()
	}
	return scheme + "://" + net.JoinHostPort(a.String(), port)
}

// List computes the hub's addresses: most portable first (public, then
// tailnet, then lan), each at most once, at most protocol.MaxHubAddresses.
// IPv6 addresses of a source are listed only when it has no IPv4 one (both
// reach the same place, and the list stays short).
func List(in Inputs) []protocol.HubAddress {
	out := []protocol.HubAddress{}
	seen := map[string]bool{}
	add := func(u, kind string) {
		if u == "" || len(out) >= protocol.MaxHubAddresses {
			return
		}
		key := strings.ToLower(strings.TrimRight(u, "/"))
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, protocol.HubAddress{URL: strings.TrimRight(u, "/"), Kind: kind})
	}
	host, port, err := net.SplitHostPort(in.Listen)
	if err != nil || port == "" || port == "0" {
		port = ""
	}
	sc, bound := listenScope(host)
	if port == "" {
		sc = scopeNone
	}

	if !in.TLS {
		// No TLS: the token would cross the network in clear, so agents take
		// http:// only to this machine (agent.CheckHubURL).
		if sc == scopeLoopback {
			add(addrURL("http", bound, port), protocol.HubAddressLAN)
		}
		return out
	}

	if pu := httpsURL(in.PublicURL); pu != "" {
		add(pu, protocol.HubAddressPublic)
	}

	// The embedded node: its own listener on the same port, whatever
	// PADDOCK_LISTEN says.
	if t := in.Tailnet; t != nil {
		if tu := httpsURL(t.URL); tu != "" {
			add(tu, protocol.HubAddressTailnet)
			if u, err := url.Parse(tu); err == nil {
				var ips []netip.Addr
				for _, s := range t.IPs {
					if a, err := netip.ParseAddr(s); err == nil {
						ips = append(ips, a.Unmap())
					}
				}
				for _, a := range preferV4(ips) {
					add(addrURL("https", a, u.Port()), protocol.HubAddressTailnet)
				}
			}
		}
	}

	// The host's own Tailscale (the system app or tailscaled), when the
	// hub listens on its addresses.
	var tailnet, lan []netip.Addr
	for _, i := range in.Interfaces {
		if !i.Up {
			continue
		}
		for _, a := range i.Addrs {
			a = a.Unmap()
			switch {
			case !listens(sc, bound, a):
			case IsTailnet(a):
				tailnet = append(tailnet, a)
			case i.Loopback || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || !a.IsPrivate():
			case virtualInterface(i.Name):
			default:
				lan = append(lan, a)
			}
		}
	}
	for _, a := range preferV4(tailnet) {
		add(addrURL("https", a, port), protocol.HubAddressTailnet)
	}

	// LAN: the mDNS name (only when the hub listens everywhere: the name
	// resolves to any of the host's addresses), then private addresses.
	switch sc {
	case scopeAll, scopeAllV4:
		if n := strings.TrimSuffix(in.LANName, "."); validHostName(n) {
			add("https://"+net.JoinHostPort(n, port), protocol.HubAddressLAN)
		}
		for _, a := range preferV4(lan) {
			add(addrURL("https", a, port), protocol.HubAddressLAN)
		}
	case scopeOne:
		for _, a := range lan {
			add(addrURL("https", a, port), protocol.HubAddressLAN)
		}
	case scopeLoopback:
		// Nowhere else: only an agent on this machine can reach it.
		add(addrURL("https", bound, port), protocol.HubAddressLAN)
	}
	return out
}

// preferV4 returns the IPv4 addresses, or the IPv6 ones when there are none.
func preferV4(as []netip.Addr) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, a := range as {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	if len(v4) > 0 {
		return v4
	}
	return v6
}

// httpsURL returns u as https://host[:port] without a trailing slash, or ""
// for anything else (another scheme, a path, a user).
func httpsURL(u string) string {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || !strings.EqualFold(p.Scheme, "https") || p.Hostname() == "" || p.User != nil ||
		(p.Path != "" && p.Path != "/") || p.RawQuery != "" || p.Fragment != "" {
		return ""
	}
	return "https://" + p.Host
}

// validHostName: letters, digits, hyphens and dots, as an mDNS name is.
func validHostName(n string) bool {
	if n == "" || len(n) > 253 || strings.HasPrefix(n, ".") || strings.Contains(n, "..") {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// HostInterfaces reads the host's network interfaces.
func HostInterfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifs))
	for _, i := range ifs {
		it := Interface{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Loopback: i.Flags&net.FlagLoopback != 0}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					it.Addrs = append(it.Addrs, ip.Unmap())
				}
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// Source gathers the inputs each time the list is computed.
type Source struct {
	Listen    string
	TLS       bool
	PublicURL string
	// Tailnet returns the embedded node (nil: off, not running, or not
	// serving the hub's key).
	Tailnet func() *Tailnet
	// Interfaces defaults to HostInterfaces.
	Interfaces func() ([]Interface, error)
	// LANName returns the host's mDNS name ("" unknown; nil: none).
	LANName func() string
}

// List computes the list now.
func (s Source) List() []protocol.HubAddress {
	in := Inputs{Listen: s.Listen, TLS: s.TLS, PublicURL: s.PublicURL}
	if s.Tailnet != nil {
		in.Tailnet = s.Tailnet()
	}
	// Ask the system only for what this listener can use (the LAN name is
	// a D-Bus call on Linux).
	sc := scopeNone
	if host, port, err := net.SplitHostPort(s.Listen); err == nil && port != "" && port != "0" && s.TLS {
		sc, _ = listenScope(host)
	}
	if sc == scopeAll || sc == scopeAllV4 || sc == scopeOne {
		ifs := s.Interfaces
		if ifs == nil {
			ifs = HostInterfaces
		}
		if list, err := ifs(); err == nil {
			in.Interfaces = list
		} else {
			slog.Debug("hub addresses: interfaces", "err", err)
		}
	}
	if s.LANName != nil && (sc == scopeAll || sc == scopeAllV4) {
		in.LANName = s.LANName()
	}
	return List(in)
}

// Tracker keeps the current list and reports changes (Tailscale connects,
// the LAN name or an address changes), so agents get it again only then.
type Tracker struct {
	Compute  func() []protocol.HubAddress
	OnChange func([]protocol.HubAddress) // optional; called from Refresh

	mu    sync.Mutex
	cur   []protocol.HubAddress
	ready bool
}

// Current returns the list (computed on first use).
func (t *Tracker) Current() []protocol.HubAddress {
	t.mu.Lock()
	if !t.ready {
		t.cur, t.ready = t.compute(), true
	}
	out := append([]protocol.HubAddress{}, t.cur...)
	t.mu.Unlock()
	return out
}

func (t *Tracker) compute() []protocol.HubAddress {
	if l := t.Compute(); l != nil {
		return l
	}
	return []protocol.HubAddress{}
}

// Refresh computes the list again and, if it changed, keeps it and calls
// OnChange. It reports whether it changed.
func (t *Tracker) Refresh() bool {
	next := t.compute()
	t.mu.Lock()
	changed := t.ready && !protocol.SameHubAddresses(t.cur, next)
	t.cur, t.ready = next, true
	t.mu.Unlock()
	if changed {
		slog.Info("hub addresses changed; sending them to connected agents", "count", len(next))
		if t.OnChange != nil {
			t.OnChange(append([]protocol.HubAddress{}, next...))
		}
	}
	return changed
}

// Run refreshes every interval (a minute is plenty: reading interfaces is
// cheap) until ctx ends.
func (t *Tracker) Run(ctx context.Context, every time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			t.Refresh()
		}
	}
}
