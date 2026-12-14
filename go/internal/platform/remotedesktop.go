package platform

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Remote desktop servers on this machine (SPEC §16.3), found by what
// listens locally: VNC on 5900-5902 (macOS Screen Sharing, x11vnc, TigerVNC,
// wayvnc…) and RDP on 3389 (Windows, xrdp, GNOME Remote Desktop). The
// Windows collector adds the RDP setting and port from the registry.

var desktopPorts = []struct {
	proto string
	port  int
}{{"vnc", 5900}, {"vnc", 5901}, {"vnc", 5902}, {"rdp", 3389}}

func listening(ctx context.Context, port int) bool {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	for _, h := range []string{"127.0.0.1", "::1"} {
		if c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(h, strconv.Itoa(port))); err == nil {
			c.Close()
			return true
		}
	}
	return false
}

func detectRemoteDesktop(ctx context.Context, extra []protocol.RemoteDesktop) []protocol.RemoteDesktop {
	out := append([]protocol.RemoteDesktop(nil), extra...)
	has := func(p string, port int) bool {
		for _, r := range out {
			if r.Protocol == p && r.Port == port {
				return true
			}
		}
		return false
	}
	for _, d := range desktopPorts {
		if !has(d.proto, d.port) && listening(ctx, d.port) {
			out = append(out, protocol.RemoteDesktop{Protocol: d.proto, Port: d.port})
		}
	}
	return out
}

func remoteDesktopCollector(extra func(ctx context.Context) []protocol.RemoteDesktop) Collector {
	return collector{"remoteDesktop", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
		var e []protocol.RemoteDesktop
		if extra != nil {
			e = extra(ctx)
		}
		if l := detectRemoteDesktop(ctx, e); len(l) > 0 {
			inv.RemoteDesktop = l
		}
		return nil
	}}
}

// NetworkFingerprint summarizes what the inventory reports about reaching
// this machine: interface addresses and desktop servers. The agent sends a
// new inventory when it changes (Tailscale joined, VPN up, VNC started…),
// instead of waiting for the next scheduled one.
func NetworkFingerprint(ctx context.Context) string {
	var parts []string
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				parts = append(parts, i.Name+"="+a.String())
			}
		}
	}
	for _, d := range detectRemoteDesktop(ctx, nil) {
		parts = append(parts, d.Protocol+":"+strconv.Itoa(d.Port))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
