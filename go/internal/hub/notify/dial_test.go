package notify

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestNotificationAddressPolicy(t *testing.T) {
	for _, c := range []struct {
		ip                  string
		plain, withLocalNet bool // allowed without / with the owner's setting
	}{
		{"203.0.113.7", true, true},
		{"2001:db8::7", true, true},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"::ffff:127.0.0.1", false, true},
		{"10.1.2.3", false, true},
		{"172.16.0.9", false, true},
		{"192.168.1.20", false, true},
		{"100.101.102.103", false, true}, // tailnet
		{"fd12:3456::1", false, true},
		{"169.254.169.254", false, false}, // cloud metadata
		{"fe80::1", false, false},
		{"100.100.100.200", false, false}, // metadata in CGNAT space
		{"fd00:ec2::254", false, false},
		{"0.0.0.0", false, false},
		{"::", false, false},
		{"224.0.0.1", false, false},
	} {
		ip := net.ParseIP(c.ip)
		if got := checkAddress(ip, false) == nil; got != c.plain {
			t.Errorf("%s without the setting: allowed=%v", c.ip, got)
		}
		if got := checkAddress(ip, true) == nil; got != c.withLocalNet {
			t.Errorf("%s with the setting: allowed=%v", c.ip, got)
		}
	}
}

func newPolicyService(t *testing.T, allowLocal bool) *Service {
	t.Helper()
	s, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if allowLocal {
		s.AllowLocal = func() bool { return true }
	}
	return s
}

// Without the owner's setting, a channel can't make the hub connect to
// its own loopback services (webhook, ntfy or SMTP).
func TestNotificationsDontReachLocalAddresses(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	s := newPolicyService(t, false)
	err := s.post(context.Background(), srv.URL+"/hook", "application/json", []byte("{}"), nil)
	if err == nil || !strings.Contains(err.Error(), "local network") || hits.Load() != 0 {
		t.Fatalf("webhook to loopback: %v (hits %d)", err, hits.Load())
	}
	err = s.ntfy(context.Background(), protocol.NotifyChannel{Type: protocol.ChannelNtfy, Server: srv.URL, Topic: "paddock-lab"}, message{Title: "t"})
	if err == nil || hits.Load() != 0 {
		t.Fatalf("ntfy to loopback: %v (hits %d)", err, hits.Load())
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	err = s.smtpSend(protocol.NotifyChannel{Type: protocol.ChannelEmail, SMTPHost: "127.0.0.1", SMTPPort: port, TLS: protocol.SMTPTLS}, []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "local network") || accepted.Load() != 0 {
		t.Fatalf("SMTP to loopback: %v (accepted %d)", err, accepted.Load())
	}

	// With the setting, loopback is reachable.
	if err := newPolicyService(t, true).post(context.Background(), srv.URL+"/hook", "application/json", []byte("{}"), nil); err != nil || hits.Load() != 1 {
		t.Fatalf("with the setting: %v (hits %d)", err, hits.Load())
	}
}

// Redirects aren't followed (they'd take the request to a host nobody
// configured), and the remote's own status text isn't passed back.
func TestNotificationsDontFollowRedirectsOrEchoStatusText(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/internal", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	s := newPolicyService(t, true)
	err := s.post(context.Background(), redirect.URL+"/hook", "application/json", []byte("{}"), nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || reached.Load() != 0 {
		t.Fatalf("redirect: %v (target reached %d)", err, reached.Load())
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		http.ReadRequest(r)
		c.Write([]byte("HTTP/1.1 500 internal-banner-v1.2.3\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}()
	err = s.post(context.Background(), "http://"+ln.Addr().String()+"/hook", "application/json", []byte("{}"), nil)
	if err == nil || strings.Contains(err.Error(), "internal-banner") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("status: %v", err)
	}
}
