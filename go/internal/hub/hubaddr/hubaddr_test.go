package hubaddr

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// A Mac or Linux host with everything at once: loopback, a LAN, the
// system Tailscale app, Docker, a VM bridge, a cable unplugged, a
// self-assigned address.
var host = []Interface{
	{Name: "lo0", Up: true, Loopback: true, Addrs: addrs("127.0.0.1", "::1")},
	{Name: "en0", Up: true, Addrs: addrs("fe80::1", "192.168.200.7", "fdcc:1:2::5", "2001:db8::7")},
	{Name: "utun4", Up: true, Addrs: addrs("100.100.0.20", "fd7a:115c:a1e0::14")},
	{Name: "docker0", Up: true, Addrs: addrs("172.17.0.1")},
	{Name: "bridge100", Up: true, Addrs: addrs("192.168.64.1")},
	{Name: "en1", Up: false, Addrs: addrs("10.20.30.40")},
	{Name: "en5", Up: true, Addrs: addrs("169.254.10.10")},
	{Name: "vEthernet (WSL)", Up: true, Addrs: addrs("172.28.0.1")},
}

var node = &Tailnet{URL: "https://paddock-hub.tailnet-example.ts.net:47800", IPs: []string{"100.100.0.10", "fd7a:115c:a1e0::a"}}

func urls(l []protocol.HubAddress) []string {
	out := make([]string, len(l))
	for i, a := range l {
		out[i] = a.Kind + " " + a.URL
	}
	return out
}

func check(t *testing.T, got []protocol.HubAddress, want ...string) {
	t.Helper()
	if g := urls(got); !reflect.DeepEqual(g, want) && !(len(g) == 0 && len(want) == 0) {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(g, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestEverythingInOrder(t *testing.T) {
	got := List(Inputs{Listen: ":47800", TLS: true, PublicURL: "https://hub.example.com/", Tailnet: node, Interfaces: host, LANName: "mini-01.local"})
	check(t, got,
		"public https://hub.example.com",
		"tailnet https://paddock-hub.tailnet-example.ts.net:47800",
		"tailnet https://100.100.0.10:47800", // the embedded node's IPv4 (its IPv6 reaches the same node)
		"tailnet https://100.100.0.20:47800", // the host's own Tailscale
		"lan https://mini-01.local:47800",    // the mDNS name
		"lan https://192.168.200.7:47800",    // not the ULA: an IPv4 reaches the same LAN
	)
	// Never: loopback, link-local, a global IPv6, Docker, the VM bridge, Hyper-V's switch, an interface that's down.
	for _, a := range got {
		for _, bad := range []string{"127.0.0.1", "::1", "fe80", "169.254", "2001:db8", "172.17.", "192.168.64.", "172.28.", "10.20.30.40"} {
			if strings.Contains(a.URL, bad) {
				t.Fatalf("listed %s", a.URL)
			}
		}
	}
}

func TestIPv6OnlyTailnetAndLAN(t *testing.T) {
	ifs := []Interface{
		{Name: "tailscale0", Up: true, Addrs: addrs("fd7a:115c:a1e0::14")},
		{Name: "eth0", Up: true, Addrs: addrs("fdcc:1:2::5", "fe80::2")},
	}
	check(t, List(Inputs{Listen: ":47800", TLS: true, Interfaces: ifs}),
		"tailnet https://[fd7a:115c:a1e0::14]:47800",
		"lan https://[fdcc:1:2::5]:47800")
	// 0.0.0.0 is IPv4 only: nothing of that is listened on.
	check(t, List(Inputs{Listen: "0.0.0.0:47800", TLS: true, Interfaces: ifs}))
	// An embedded node with only an IPv6 address.
	check(t, List(Inputs{Listen: "127.0.0.1:47800", TLS: true, Tailnet: &Tailnet{URL: node.URL, IPs: []string{"fd7a:115c:a1e0::a"}}}),
		"tailnet https://paddock-hub.tailnet-example.ts.net:47800",
		"tailnet https://[fd7a:115c:a1e0::a]:47800",
		"lan https://127.0.0.1:47800")
}

func TestListenOnOneAddress(t *testing.T) {
	// A LAN address: only it (the .local name resolves to others the hub doesn't listen on).
	check(t, List(Inputs{Listen: "192.168.200.7:47800", TLS: true, Interfaces: host, LANName: "mini-01.local"}),
		"lan https://192.168.200.7:47800")
	// The host's Tailscale address: only it.
	check(t, List(Inputs{Listen: "100.100.0.20:47800", TLS: true, Interfaces: host, LANName: "mini-01.local"}),
		"tailnet https://100.100.0.20:47800")
	// The embedded node and public mode have listeners of their own.
	check(t, List(Inputs{Listen: "100.100.0.20:47800", TLS: true, PublicURL: "https://hub.example.com", Tailnet: node, Interfaces: host}),
		"public https://hub.example.com",
		"tailnet https://paddock-hub.tailnet-example.ts.net:47800",
		"tailnet https://100.100.0.10:47800",
		"tailnet https://100.100.0.20:47800")
	// A global address or a Docker bridge address: nothing from the interfaces.
	check(t, List(Inputs{Listen: "[2001:db8::7]:47800", TLS: true, Interfaces: host}))
	check(t, List(Inputs{Listen: "172.17.0.1:47800", TLS: true, Interfaces: host}))
	// A host name: which interface it is isn't known.
	check(t, List(Inputs{Listen: "hub.example:47800", TLS: true, Interfaces: host, LANName: "mini-01.local"}))
}

func TestLoopbackOnly(t *testing.T) {
	// This Mac's hub before the network is opened: only agents on this Mac reach it.
	check(t, List(Inputs{Listen: "127.0.0.1:47800", TLS: true, Interfaces: host, LANName: "mini-01.local"}),
		"lan https://127.0.0.1:47800")
	check(t, List(Inputs{Listen: "localhost:47800", TLS: true, Interfaces: host}), "lan https://127.0.0.1:47800")
	check(t, List(Inputs{Listen: "[::1]:47800", TLS: true, Interfaces: host}), "lan https://[::1]:47800")
	// With Tailscale on, the tailnet name comes first.
	check(t, List(Inputs{Listen: "127.0.0.1:47800", TLS: true, Tailnet: node, Interfaces: host}),
		"tailnet https://paddock-hub.tailnet-example.ts.net:47800",
		"tailnet https://100.100.0.10:47800",
		"lan https://127.0.0.1:47800")
}

func TestWithoutTLS(t *testing.T) {
	// Agents take http:// only to this machine: everything else is left out,
	// the embedded node's http:// URL included.
	plain := &Tailnet{URL: "http://paddock-hub.tailnet-example.ts.net:47800", IPs: node.IPs}
	check(t, List(Inputs{Listen: "127.0.0.1:47800", TLS: false, Tailnet: plain, Interfaces: host}), "lan http://127.0.0.1:47800")
	check(t, List(Inputs{Listen: ":47800", TLS: false, Tailnet: plain, Interfaces: host, LANName: "mini-01.local"}))
	// An embedded node that doesn't serve the hub's key is not passed at all
	// (Source.Tailnet returns nil); an http:// URL is refused anyway.
	check(t, List(Inputs{Listen: ":47800", TLS: true, Tailnet: plain}))
}

func TestPublicURLMustBeHTTPS(t *testing.T) {
	for _, u := range []string{"http://hub.example.com", "https://hub.example.com/paddock", "https://alex@hub.example.com", "hub.example.com", ""} {
		check(t, List(Inputs{Listen: "127.0.0.1:47800", TLS: true, PublicURL: u}), "lan https://127.0.0.1:47800")
	}
	check(t, List(Inputs{Listen: "127.0.0.1:47800", TLS: true, PublicURL: "https://hub.example.com:8443"}),
		"public https://hub.example.com:8443", "lan https://127.0.0.1:47800")
}

func TestLANNameIsChecked(t *testing.T) {
	ifs := []Interface{{Name: "en0", Up: true, Addrs: addrs("192.168.200.7")}}
	for _, n := range []string{"", "bad name.local", "a/b.local", "..local", "mini-01.local."} {
		got := List(Inputs{Listen: ":47800", TLS: true, Interfaces: ifs, LANName: n})
		want := []string{"lan https://192.168.200.7:47800"}
		if n == "mini-01.local." {
			want = append([]string{"lan https://mini-01.local:47800"}, want...)
		}
		check(t, got, want...)
	}
}

func TestAtMostEight(t *testing.T) {
	var lan []netip.Addr
	for i := range 12 {
		lan = append(lan, netip.MustParseAddr(fmt.Sprintf("10.20.30.%d", i+1)))
	}
	ifs := []Interface{{Name: "en0", Up: true, Addrs: lan}, {Name: "utun4", Up: true, Addrs: addrs("100.100.0.20")}}
	got := List(Inputs{Listen: ":47800", TLS: true, PublicURL: "https://hub.example.com", Tailnet: node, Interfaces: ifs, LANName: "mini-01.local"})
	if len(got) != protocol.MaxHubAddresses {
		t.Fatalf("%d addresses", len(got))
	}
	// Most portable first, so the cap drops LAN addresses.
	if got[0].Kind != protocol.HubAddressPublic || got[3].URL != "https://100.100.0.20:47800" || got[4].URL != "https://mini-01.local:47800" || got[7].URL != "https://10.20.30.3:47800" {
		t.Fatalf("order %v", urls(got))
	}
	// No duplicates: the public URL is also the tailnet name, say.
	dup := List(Inputs{Listen: "127.0.0.1:47800", TLS: true, PublicURL: "https://Paddock-Hub.tailnet-example.ts.net:47800", Tailnet: node})
	check(t, dup, "public https://Paddock-Hub.tailnet-example.ts.net:47800", "tailnet https://100.100.0.10:47800", "lan https://127.0.0.1:47800")
}

func TestTrackerReportsOnlyChanges(t *testing.T) {
	list := []protocol.HubAddress{{URL: "https://mini-01.local:47800", Kind: protocol.HubAddressLAN}}
	var pushed [][]protocol.HubAddress
	tr := &Tracker{Compute: func() []protocol.HubAddress { return append([]protocol.HubAddress{}, list...) },
		OnChange: func(l []protocol.HubAddress) { pushed = append(pushed, l) }}
	if got := tr.Current(); len(got) != 1 {
		t.Fatalf("current %v", got)
	}
	if tr.Refresh() || len(pushed) != 0 {
		t.Fatal("unchanged list reported")
	}
	// Tailscale connects.
	list = append([]protocol.HubAddress{{URL: node.URL, Kind: protocol.HubAddressTailnet}}, list...)
	if !tr.Refresh() || len(pushed) != 1 || len(pushed[0]) != 2 || pushed[0][0].Kind != protocol.HubAddressTailnet {
		t.Fatalf("change: %v", pushed)
	}
	if tr.Refresh() || len(pushed) != 1 {
		t.Fatal("reported twice")
	}
	// Callers get copies.
	c := tr.Current()
	c[0].URL = "https://tampered.example"
	if tr.Current()[0].URL != node.URL {
		t.Fatal("Current shares its slice")
	}
	// No addresses at all is an empty list, never nil (welcome sends []).
	list = nil
	tr.Refresh()
	if got := tr.Current(); got == nil || len(got) != 0 {
		t.Fatalf("empty: %#v", got)
	}
}

func TestSourceUsesInjectedInterfaces(t *testing.T) {
	s := Source{Listen: ":47800", TLS: true, Interfaces: func() ([]Interface, error) { return host, nil },
		LANName: func() string { return "mini-01.local" }, Tailnet: func() *Tailnet { return nil }}
	check(t, s.List(),
		"tailnet https://100.100.0.20:47800",
		"lan https://mini-01.local:47800",
		"lan https://192.168.200.7:47800")
}

func TestSourceAsksOnlyForWhatItUses(t *testing.T) {
	asked := map[string]int{}
	s := Source{Listen: "127.0.0.1:47800", TLS: true,
		Interfaces: func() ([]Interface, error) { asked["interfaces"]++; return host, nil },
		LANName:    func() string { asked["name"]++; return "mini-01.local" }}
	check(t, s.List(), "lan https://127.0.0.1:47800")
	s.Listen = "192.168.200.7:47800"
	check(t, s.List(), "lan https://192.168.200.7:47800")
	s.Listen, s.TLS = ":47800", false
	check(t, s.List())
	if asked["interfaces"] != 1 || asked["name"] != 0 {
		t.Fatalf("asked %v", asked)
	}
}
