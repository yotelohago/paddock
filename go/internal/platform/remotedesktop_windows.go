package platform

import (
	"context"

	"golang.org/x/sys/windows/registry"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// windowsRDP: Remote Desktop is on when fDenyTSConnections is 0; its port
// is in the RDP-Tcp WinStation (3389 unless changed).
func windowsRDP(context.Context) []protocol.RemoteDesktop {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	deny, _, err := k.GetIntegerValue("fDenyTSConnections")
	k.Close()
	if err != nil || deny != 0 {
		return nil
	}
	port := 3389
	if w, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, registry.QUERY_VALUE); err == nil {
		if p, _, err := w.GetIntegerValue("PortNumber"); err == nil && p > 0 && p < 65536 {
			port = int(p)
		}
		w.Close()
	}
	return []protocol.RemoteDesktop{{Protocol: "rdp", Port: port}}
}
