//go:build linux

package discovery

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

// Avahi constants (avahi-common/defs.h).
const (
	avahiIfaceUnspec = int32(-1)
	avahiProtoUnspec = int32(-1)
)

func announce(ctx context.Context, s Service) error {
	if s.LocalOnly {
		return errors.New("hub listens on loopback only; not announcing on the LAN")
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	server := conn.Object("org.freedesktop.Avahi", "/")
	var path dbus.ObjectPath
	if err := server.Call("org.freedesktop.Avahi.Server.EntryGroupNew", 0).Store(&path); err != nil {
		return err // Avahi not installed/running
	}
	group := conn.Object("org.freedesktop.Avahi", path)
	txt := make([][]byte, 0, len(s.TXT()))
	for _, e := range s.TXT() {
		txt = append(txt, []byte(e))
	}
	if call := group.Call("org.freedesktop.Avahi.EntryGroup.AddService", 0, avahiIfaceUnspec, avahiProtoUnspec, uint32(0),
		s.Name, ServiceType, "", "", uint16(s.Port), txt); call.Err != nil {
		return call.Err
	}
	if call := group.Call("org.freedesktop.Avahi.EntryGroup.Commit", 0); call.Err != nil {
		return call.Err
	}
	announced(s)
	<-ctx.Done()
	group.Call("org.freedesktop.Avahi.EntryGroup.Free", 0)
	return nil
}
