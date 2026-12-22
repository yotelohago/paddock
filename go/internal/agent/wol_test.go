//go:build !readonly

package agent

import (
	"bytes"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestWakeOnLanCommand(t *testing.T) {
	var mu sync.Mutex
	var sent []netip.AddrPort
	var payloads [][]byte
	orig := sendUDP
	sendUDP = func(dst netip.AddrPort, p []byte) error {
		mu.Lock()
		defer mu.Unlock()
		sent, payloads = append(sent, dst), append(payloads, p)
		return nil
	}
	t.Cleanup(func() { sendUDP = orig })

	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("W1", protocol.KindWakeOnLan, protocol.WakeOnLanArgs{MAC: "A4-FC-14-00-00-02", Broadcast: "255.255.255.255"}, "root", 30))
	if r := waitResult(t, a, "W1"); r.Status != protocol.CmdSucceeded {
		t.Fatalf("result %+v", r)
	}
	mu.Lock()
	if len(sent) != 3 || sent[0].String() != "255.255.255.255:9" {
		t.Fatalf("sent %v", sent)
	}
	mac, _ := protocol.ParseMAC("a4:fc:14:00:00:02")
	if !bytes.Equal(payloads[0], protocol.MagicPacket(mac)) {
		t.Fatalf("payload %x", payloads[0])
	}
	mu.Unlock()
	if !strings.Contains(output(a, "W1", "stdout"), "a4:fc:14:00:00:02") {
		t.Fatalf("output %q", output(a, "W1", "stdout"))
	}

	// A directed broadcast of one of this machine's subnets (if it has one).
	if cidrs := platform.LocalIPv4CIDRs(); len(cidrs) > 0 {
		if bc, err := protocol.BroadcastOf(cidrs[0]); err == nil {
			run(a, s, batch("W2", protocol.KindWakeOnLan, map[string]any{"mac": "a4:fc:14:00:00:02", "broadcast": bc.String(), "port": 7}, "root", 30))
			if r := waitResult(t, a, "W2"); r.Status != protocol.CmdSucceeded {
				t.Fatalf("directed broadcast refused: %+v", r)
			}
		}
	}

	// Refused: bad MAC, a unicast/foreign address, a bad port.
	for i, args := range []map[string]any{
		{"mac": "00:00:00:00:00:00", "broadcast": "255.255.255.255"},
		{"mac": "a4:fc:14:00:00:02", "broadcast": "203.0.113.255"},
		{"mac": "a4:fc:14:00:00:02", "broadcast": "255.255.255.255", "port": 22},
	} {
		id := "WX" + string(rune('0'+i))
		run(a, s, batch(id, protocol.KindWakeOnLan, args, "root", 30))
		if r := waitResult(t, a, id); r.Status != protocol.CmdFailed {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if n := len(sent); n != 3 && n != 6 {
		t.Fatalf("refused commands sent packets: %d", n)
	}
}
