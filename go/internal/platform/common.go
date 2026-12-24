package platform

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func itoa(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func hasCGNAT(v4 []net.IP) bool {
	for _, ip := range v4 {
		if cgnat.Contains(ip) {
			return true
		}
	}
	return false
}

// collectInterfaces is shared by both OSes (pure Go).
// RouteSourceIP is the local address the OS would use to reach dst: a routing
// table lookup ("connecting" a UDP socket sends nothing). The documentation
// addresses below stand for "anywhere off this network": the result is the
// default route's source address, nil when there's no default route.
func RouteSourceIP(network, dst string) net.IP {
	c, err := net.Dial(network, dst)
	if err != nil {
		return nil
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsUnspecified() {
		return a.IP
	}
	return nil
}

func collectInterfaces(ctx context.Context, inv *protocol.Inventory) error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	// The interface carrying the default route (IPv4 first, else IPv6).
	route := RouteSourceIP("udp4", "192.0.2.1:9")
	if route == nil {
		route = RouteSourceIP("udp6", "[2001:db8::1]:9")
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		var v4ips []net.IP
		out := protocol.Interface{Name: i.Name, IPv4: []string{}, IPv6: []string{}}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ipn.IP.IsLinkLocalUnicast() {
				continue // fe80::/10 and 169.254/16 are noise for inventory
			}
			if route != nil && ipn.IP.Equal(route) {
				out.Primary = true
			}
			if v4 := ipn.IP.To4(); v4 != nil {
				out.IPv4 = append(out.IPv4, v4.String())
				ones, bits := ipn.Mask.Size()
				if bits == 128 && ones >= 96 { // a v4 mask in 16-byte form
					ones, bits = ones-96, 32
				}
				if bits == 32 {
					out.IPv4CIDRs = append(out.IPv4CIDRs, v4.String()+"/"+strconv.Itoa(ones))
				}
				v4ips = append(v4ips, v4)
			} else {
				out.IPv6 = append(out.IPv6, ipn.IP.String())
			}
		}
		if len(out.IPv4) == 0 && len(out.IPv6) == 0 {
			continue
		}
		if mac := i.HardwareAddr.String(); mac != "" {
			out.MAC = &mac
		}
		out.IsTailscale = i.Name == "tailscale0" || isTailscaleIface(i.Name, v4ips)
		inv.Interfaces = append(inv.Interfaces, out)
	}
	return nil
}

// UpdatesCollector caches a slow update check (SPEC §5: 6 h schedule + on demand).
type UpdatesCollector struct {
	name    string
	timeout time.Duration
	maxAge  time.Duration
	check   func(ctx context.Context) ([]protocol.SoftwareUpdate, error)

	mu        sync.Mutex
	cached    []protocol.SoftwareUpdate
	checkedAt time.Time
	force     bool
}

func NewUpdatesCollector(name string, timeout, maxAge time.Duration, check func(ctx context.Context) ([]protocol.SoftwareUpdate, error)) *UpdatesCollector {
	return &UpdatesCollector{name: name, timeout: timeout, maxAge: maxAge, check: check}
}

func (u *UpdatesCollector) Name() string           { return u.name }
func (u *UpdatesCollector) Timeout() time.Duration { return u.timeout }

// Invalidate makes the next Collect re-run the check (checkUpdates command).
func (u *UpdatesCollector) Invalidate() {
	u.mu.Lock()
	u.force = true
	u.mu.Unlock()
}

func (u *UpdatesCollector) Collect(ctx context.Context, inv *protocol.Inventory) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.force || u.checkedAt.IsZero() || time.Since(u.checkedAt) > u.maxAge {
		ups, err := u.check(ctx)
		if err != nil {
			if u.checkedAt.IsZero() {
				return err
			}
			// Keep serving the last good result.
		} else {
			u.cached, u.checkedAt, u.force = ups, time.Now().UTC(), false
		}
	}
	inv.SoftwareUpdates = append([]protocol.SoftwareUpdate(nil), u.cached...)
	if !u.checkedAt.IsZero() {
		t := u.checkedAt
		inv.SoftwareUpdatesCheckedAt = &t
	}
	return nil
}

// limaCollector runs `limactl list --json` as the configured (or console) user.
// Skipped silently when Lima is not installed.
func limaCollector(opts Options, consoleUser func() string) Collector {
	return collector{"limaVMs", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
		// limactl is the user's own tool (Homebrew): it's looked up and run
		// as that user, never as root.
		u := opts.LimaUser
		if u == "" {
			u = consoleUser()
		}
		if u == "" {
			if !HasUserTool("limactl") {
				return nil
			}
			return errors.New("no limaUser configured and nobody logged in")
		}
		if _, _, err := LookPathAs(u, "limactl"); err != nil {
			return nil
		}
		out, err := Run(ctx, u, "limactl", "list", "--json")
		if err != nil {
			return err
		}
		inv.LimaVMs = ParseLimactlList(out)
		return nil
	}}
}

// brewCollector runs `brew outdated --json=v2` as the configured user or the
// owner of the Homebrew prefix (brew refuses to run as root).
func brewCollector(opts Options, prefix string) Collector {
	return collector{"homebrew", 60 * time.Second, func(ctx context.Context, inv *protocol.Inventory) error {
		// brew is looked up and run as its owner, never as root.
		u := opts.BrewUser
		if u == "" {
			u = ownerOf(prefix)
		}
		if u == "" || u == "root" {
			if !HasUserTool("brew") {
				return nil
			}
			return errors.New("set brewUser: cannot determine the Homebrew owner")
		}
		if _, _, err := LookPathAs(u, "brew"); err != nil {
			return nil
		}
		out, err := Run(ctx, u, "brew", "outdated", "--json=v2")
		if err != nil {
			return err
		}
		n, err := ParseBrewOutdated(out)
		if err != nil {
			return err
		}
		inv.Homebrew = &protocol.Homebrew{Installed: true, OutdatedCount: n}
		return nil
	}}
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return s
}

// LocalIPv4CIDRs lists this machine's IPv4 addresses with their prefix
// length (up interfaces, no loopback), e.g. 192.0.2.21/24.
func LocalIPv4CIDRs() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			ones, bits := ipn.Mask.Size()
			if bits == 128 && ones >= 96 {
				ones, bits = ones-96, 32
			}
			if bits == 32 {
				out = append(out, ipn.IP.To4().String()+"/"+strconv.Itoa(ones))
			}
		}
	}
	return out
}
