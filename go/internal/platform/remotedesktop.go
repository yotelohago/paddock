package platform

import (
	"context"
	"net"
	"strconv"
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
