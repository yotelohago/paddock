//go:build linux

package discovery

import (
	"context"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// LANName is the host name Avahi answers for ("mini-01.local"), "" when
// Avahi doesn't run (then no .local name reaches this host).
func LANName() string {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return ""
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var fqdn string
	if err := conn.Object("org.freedesktop.Avahi", "/").CallWithContext(ctx, "org.freedesktop.Avahi.Server.GetHostNameFqdn", 0).Store(&fqdn); err != nil {
		return ""
	}
	return strings.TrimSuffix(fqdn, ".")
}
