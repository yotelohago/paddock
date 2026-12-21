package views

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestPrimaryIPv4(t *testing.T) {
	ifs := []protocol.Interface{
		{Name: "eth0", IPv4: []string{"192.168.5.15"}},
		{Name: "lima0", IPv4: []string{"192.168.64.7"}, Primary: true},
		{Name: "tailscale0", IPv4: []string{"100.64.0.1"}, IsTailscale: true},
	}
	if got := PrimaryIPv4(ifs); got == nil || *got != "192.168.64.7" {
		t.Fatalf("default-route interface: %v", got)
	}
	// Older agents (no primary flag): en* first, then anything but Tailscale.
	old := []protocol.Interface{{Name: "utun3", IPv4: []string{"100.64.0.1"}, IsTailscale: true}, {Name: "bridge0", IPv4: []string{"10.0.0.1"}}, {Name: "en1", IPv4: []string{"192.168.1.9"}}}
	if got := PrimaryIPv4(old); got == nil || *got != "192.168.1.9" {
		t.Fatalf("fallback: %v", got)
	}
	if n, _ := PrimaryInterface(ifs); n == nil || *n != "lima0" {
		t.Fatalf("interface name: %v", n)
	}
	if n, a := PrimaryInterface(nil); n != nil || a != nil {
		t.Fatal("no interfaces: nil")
	}
}

func TestTailscaleIPv4(t *testing.T) {
	ifs := []protocol.Interface{{Name: "en0", IPv4: []string{"192.168.1.9"}, Primary: true}, {Name: "utun4", IPv4: []string{"100.81.0.9"}, IsTailscale: true}}
	if got := TailscaleIPv4(ifs); got == nil || *got != "100.81.0.9" {
		t.Fatalf("%v", got)
	}
	if TailscaleIPv4(ifs[:1]) != nil {
		t.Fatal("no tailnet, no address")
	}
}

// The SSH host keys go from the inventory to the machine summary (for pinning).
func TestSummaryCarriesSSHHostKeys(t *testing.T) {
	keys := []protocol.SSHHostKey{{Type: "ssh-ed25519", Fingerprint: "SHA256:r14yXER44cUHGj5QsC3vqModAtHOttjUB50q1d/beuY"}}
	if s := Summary(&protocol.Inventory{SSHHostKeys: keys}); len(s.SSHHostKeys) != 1 || s.SSHHostKeys[0] != keys[0] {
		t.Fatalf("summary %+v", s.SSHHostKeys)
	}
	if s := Summary(&protocol.Inventory{}); s.SSHHostKeys != nil {
		t.Fatal("no keys reported: none in the summary")
	}
}
