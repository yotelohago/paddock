package public

import (
	"net"
	"testing"
	"time"
)

// One client can hold only so many connections open; closing one makes
// room for another.
func TestConnectionsLimitedPerClient(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := LimitConns(inner, 2)
	defer ln.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// closed reports whether the hub closed c (EOF) rather than holding it.
	closed := func(c net.Conn) bool {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		ne, ok := err.(net.Error)
		return !(ok && ne.Timeout())
	}
	a, b := dial(), dial()
	first := <-accepted
	<-accepted
	if closed(a) || closed(b) {
		t.Fatal("a connection under the limit was closed")
	}
	if c := dial(); !closed(c) {
		t.Fatal("a third connection from the same client was kept")
	}
	first.Close()
	if c := dial(); closed(c) {
		t.Fatal("no room after one closed")
	}
}

func TestClientKey(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.7:443":               "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:443":  "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:5000": "2001:db8:1:2::/64",
		"[::ffff:192.0.2.7]:443":      "192.0.2.7",
	} {
		a, _ := net.ResolveTCPAddr("tcp", addr)
		if got := clientKey(a); got != want {
			t.Errorf("%s: %s", addr, got)
		}
	}
}
