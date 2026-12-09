package public

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type ctxKey struct{}

// FromPublic reports whether r arrived on the public listener.
func FromPublic(r *http.Request) bool {
	v, _ := r.Context().Value(ctxKey{}).(bool)
	return v
}

// Guard limits each client IP on the public listener and marks its requests
// (FromPublic) so the API can apply public-only rules. Client IPs come from
// the connection only: X-Forwarded-For is not trusted.
type Guard struct {
	Rate       float64 // sustained requests per second per IP
	Burst      float64 // bucket size
	MaxFails   int     // 401/403 responses per IP within FailWindow before a ban
	FailWindow time.Duration
	Ban        time.Duration
	Now        func() time.Time

	mu      sync.Mutex
	clients map[string]*client
	lastGC  time.Time
}

type client struct {
	tokens    float64
	last      time.Time
	fails     []time.Time
	bannedTil time.Time
}

// NewGuard has defaults sized for agents (one socket each, occasional HTTP)
// and an admin app, well below what scanning or guessing needs.
func NewGuard() *Guard {
	return &Guard{Rate: 5, Burst: 60, MaxFails: 10, FailWindow: time.Minute, Ban: 15 * time.Minute, Now: time.Now}
}

func (g *Guard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		if wait, ok := g.allow(ip); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Error(w, `{"error":"too many requests"}`, http.StatusTooManyRequests)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), ctxKey{}, true)))
		if rec.status == http.StatusUnauthorized || rec.status == http.StatusForbidden {
			g.fail(ip)
		}
	})
}

func (g *Guard) allow(ip string) (time.Duration, bool) {
	now := g.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.clients == nil {
		g.clients = map[string]*client{}
	}
	g.gc(now)
	c := g.clients[ip]
	if c == nil {
		c = &client{tokens: g.Burst, last: now}
		g.clients[ip] = c
	}
	if now.Before(c.bannedTil) {
		return c.bannedTil.Sub(now), false
	}
	c.tokens = min(g.Burst, c.tokens+now.Sub(c.last).Seconds()*g.Rate)
	c.last = now
	if c.tokens < 1 {
		return time.Duration((1 - c.tokens) / g.Rate * float64(time.Second)), false
	}
	c.tokens--
	return 0, true
}

func (g *Guard) fail(ip string) {
	now := g.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.clients[ip]
	if c == nil {
		return
	}
	keep := c.fails[:0]
	for _, t := range c.fails {
		if now.Sub(t) < g.FailWindow {
			keep = append(keep, t)
		}
	}
	c.fails = append(keep, now)
	if len(c.fails) >= g.MaxFails {
		c.bannedTil = now.Add(g.Ban)
		c.fails = nil
	}
}

// gc drops idle, unbanned clients every few minutes so the map stays small.
func (g *Guard) gc(now time.Time) {
	if now.Sub(g.lastGC) < 5*time.Minute {
		return
	}
	g.lastGC = now
	for ip, c := range g.clients {
		if now.After(c.bannedTil) && now.Sub(c.last) > 10*time.Minute {
			delete(g.clients, ip)
		}
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wrote {
		s.status, s.wrote = code, true
	}
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController and the WebSocket upgrade reach the
// underlying writer (Hijacker, Flusher).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
