package public

import (
	"net"
	"sync"
)

// MaxConnsPerIP bounds the connections one client (an IPv4 address, an
// IPv6 /64) may hold open on the public listener: each agent needs one,
// the admin app a few, so this leaves room for a good number of machines
// behind one NAT while keeping one client from tying up the hub.
const MaxConnsPerIP = 256

// LimitConns caps open connections per client on ln: one over the cap is
// closed as soon as it's accepted. Client addresses come from the
// connection, like Guard's.
func LimitConns(ln net.Listener, perIP int) net.Listener {
	return &connLimiter{Listener: ln, max: perIP, open: map[string]int{}}
}

type connLimiter struct {
	net.Listener
	max  int
	mu   sync.Mutex
	open map[string]int
}

// clientKey is an IPv4 address, or an IPv6 address's /64.
func clientKey(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (l *connLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := clientKey(c.RemoteAddr())
		l.mu.Lock()
		if l.open[key] >= l.max {
			l.mu.Unlock()
			c.Close()
			continue
		}
		l.open[key]++
		l.mu.Unlock()
		return &limitedConn{Conn: c, release: func() { l.release(key) }}, nil
	}
}

func (l *connLimiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[key]--; l.open[key] <= 0 {
		delete(l.open, key)
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
