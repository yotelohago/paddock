package notify

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"syscall"
	"time"
)

// Where notifications may connect. An admin who configures a channel
// chooses its host, so without a check the hub would connect anywhere it
// can reach on an admin's behalf: its own loopback services, the local
// network, a cloud metadata endpoint. The address actually dialed (after
// DNS, so a name that changes its answer can't get round it) must be
// public, or local with the owner's setting (HubSettings.notifyLocalNetwork).
// Link-local and metadata addresses never are.

var (
	// local: reachable only with the owner's setting (a self-hosted ntfy or
	// mail relay on the LAN, on this machine or on the tailnet).
	localNets = cidrs("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7")
	// never: link-local (cloud metadata lives there), "this network",
	// multicast and broadcast, and the metadata addresses outside them.
	neverNets = cidrs("0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "fe80::/10", "ff00::/8",
		"100.100.100.200/32", "fd00:ec2::254/128")
)

func cidrs(s ...string) []*net.IPNet {
	out := make([]*net.IPNet, len(s))
	for i, c := range s {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out[i] = n
	}
	return out
}

func in(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// refusedAddress: a notification may not connect to ip.
type refusedAddress struct {
	ip    net.IP
	local bool
}

func (e refusedAddress) Error() string {
	if e.local {
		return fmt.Sprintf("%s is on this machine or the local network: an owner can let notifications reach it (hub settings, notifyLocalNetwork)", e.ip)
	}
	return fmt.Sprintf("%s is a link-local or reserved address: notifications never go there", e.ip)
}

// checkAddress returns why the hub may not connect to ip (nil: it may).
func checkAddress(ip net.IP, allowLocal bool) error {
	if ip == nil {
		return refusedAddress{ip: ip}
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	switch {
	case in(ip, neverNets):
		return refusedAddress{ip: ip}
	case in(ip, localNets) && !allowLocal:
		return refusedAddress{ip: ip, local: true}
	}
	return nil
}

// dialer connects only where checkAddress allows; proxies the hub was
// started with (HTTPS_PROXY and the like) are the operator's choice and
// are dialed as they are.
func (s *Service) dialer() *net.Dialer {
	proxies := proxyAddrs()
	return &net.Dialer{Timeout: 15 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		if proxies[address] {
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		return checkAddress(net.ParseIP(host), s.AllowLocal != nil && s.AllowLocal())
	}}
}

// proxyAddrs: the resolved addresses of the configured HTTP proxies.
func proxyAddrs() map[string]bool {
	out := map[string]bool{}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		u, err := url.Parse(os.Getenv(k))
		if err != nil || u.Host == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"https": "443", "socks5": "1080"}[u.Scheme]
			if port == "" {
				port = "80"
			}
		}
		ips, _ := net.LookupIP(u.Hostname())
		for _, ip := range ips {
			out[net.JoinHostPort(ip.String(), port)] = true
		}
	}
	return out
}

// httpClient: the dial check, no redirects (a 3xx is an error: following
// one would take the request to a host nobody configured).
func (s *Service) httpClient() *http.Client {
	d := s.dialer()
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = d.DialContext
	return &http.Client{Timeout: 15 * time.Second, Transport: t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
