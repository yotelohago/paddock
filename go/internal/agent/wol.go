//go:build !readonly

package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// sendUDP sends one datagram (replaced in tests).
var sendUDP = func(dst netip.AddrPort, payload []byte) error {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst)) // Go sets SO_BROADCAST on IPv4 UDP sockets
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write(payload)
	return err
}

// wakeOnLan sends a magic packet for another machine on this network, to the
// broadcast address the admin signed. Only 255.255.255.255 or the broadcast
// of one of this machine's own IPv4 subnets is accepted, so the command
// can't aim packets at hosts elsewhere. Sent three times, 100 ms apart, as
// sleeping network cards can miss one.
func (r *runner) wakeOnLan(v verified, raw json.RawMessage) cmdResult {
	var a protocol.WakeOnLanArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return failed("args: %v", err)
	}
	mac, dst, port, err := protocol.ValidateWakeOnLan(a, platform.LocalIPv4CIDRs())
	if err != nil {
		return failed("%v", err)
	}
	pkt := protocol.MagicPacket(mac)
	to := netip.AddrPortFrom(dst, uint16(port))
	for i := range 3 {
		if i > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		if err := sendUDP(to, pkt); err != nil {
			return failed("sending the magic packet to %s: %v", to, err)
		}
	}
	r.output(v.CommandID, "stdout", 0, fmt.Sprintf("sent a Wake-on-LAN magic packet for %s to %s (3 times)\n", mac, to))
	return ok()
}
