package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Public IP and approximate location (opt-in). The hub's setting
// publicIPLookup reaches the agent as watch.publicIP. Only while it is on
// does the agent ask the geolocation service (protocol.PublicIPSource:
// ipapi.co, HTTPS, no account or key) — once over IPv4 and once over IPv6,
// at most every protocol.PublicIPMaxAge, from inventory collection. When it
// is off, nothing is sent and what an earlier lookup found is dropped.

// publicIPEndpoint is what the lookup asks (replaced in tests).
var publicIPEndpoint = "https://" + protocol.PublicIPSource + "/json/"

// publicIPRetry: after a failed lookup, try again no sooner than this.
const publicIPRetry = time.Hour

type publicIPLookup struct {
	mu      sync.Mutex
	enabled bool
	last    *protocol.PublicNetwork
	nextTry time.Time
	// dial, when set, replaces the network dialer (tests).
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// set turns the lookup on or off; true when that changed.
func (p *publicIPLookup) set(on bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.enabled == on {
		return false
	}
	p.enabled = on
	if !on {
		p.last, p.nextTry = nil, time.Time{}
	}
	return true
}

// forInventory is the inventory's publicNetwork: nil while off; the cached
// answer while it is fresh; else a new lookup (a failure keeps the previous
// answer, marked with the error).
func (p *publicIPLookup) forInventory(ctx context.Context, now time.Time) *protocol.PublicNetwork {
	p.mu.Lock()
	if !p.enabled {
		p.mu.Unlock()
		return nil
	}
	fresh := p.last != nil && p.last.Error == "" && now.Sub(p.last.CheckedAt) < protocol.PublicIPMaxAge
	if fresh || now.Before(p.nextTry) {
		out := p.last
		p.mu.Unlock()
		return out
	}
	p.mu.Unlock()

	got, err := p.lookup(ctx, now)

	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.enabled { // turned off meanwhile
		return nil
	}
	if err != nil {
		p.nextTry = now.Add(publicIPRetry)
		if p.last == nil {
			p.last = &protocol.PublicNetwork{CheckedAt: now.UTC(), Source: protocol.PublicIPSource}
		}
		c := *p.last
		c.Error = err.Error()
		p.last = &c
		return p.last
	}
	p.last, p.nextTry = got, time.Time{}
	return got
}

// lookup asks the service over IPv4 (address and location) and IPv6 (the
// address); one of the two answering is enough.
func (p *publicIPLookup) lookup(ctx context.Context, now time.Time) (*protocol.PublicNetwork, error) {
	v4, err4 := p.ask(ctx, "tcp4")
	v6, err6 := p.ask(ctx, "tcp6")
	switch {
	case err4 != nil && err6 != nil:
		return nil, err4
	case err4 != nil:
		v4 = v6 // IPv6-only machine: location from the IPv6 answer
	}
	out := *v4
	out.IPv4, out.IPv6 = "", ""
	for _, a := range []*protocol.PublicNetwork{v4, v6} {
		if a == nil {
			continue
		}
		if a.IPv4 != "" {
			out.IPv4 = a.IPv4
		}
		if a.IPv6 != "" {
			out.IPv6 = a.IPv6
		}
	}
	out.CheckedAt, out.Source = now.UTC(), protocol.PublicIPSource
	return &out, nil
}

func (p *publicIPLookup) ask(ctx context.Context, network string) (*protocol.PublicNetwork, error) {
	dial := p.dial
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return dial(ctx, network, addr) },
		// Never through a proxy: the answer must be this machine's own address.
		Proxy:               nil,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicIPEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "paddock-agent/"+Version)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s over %s: %w", protocol.PublicIPSource, strings.TrimPrefix(network, "tcp"), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered HTTP %d", protocol.PublicIPSource, resp.StatusCode)
	}
	return ParseIPAPI(body)
}

// ParseIPAPI reads an ipapi.co /json/ answer.
func ParseIPAPI(body []byte) (*protocol.PublicNetwork, error) {
	var r struct {
		IP          string   `json:"ip"`
		City        string   `json:"city"`
		Region      string   `json:"region"`
		CountryName string   `json:"country_name"`
		CountryCode string   `json:"country_code"`
		Latitude    *float64 `json:"latitude"`
		Longitude   *float64 `json:"longitude"`
		Timezone    string   `json:"timezone"`
		ASN         string   `json:"asn"`
		Org         string   `json:"org"`
		Error       bool     `json:"error"`
		Reason      string   `json:"reason"`
		Message     string   `json:"message"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: unexpected answer: %w", protocol.PublicIPSource, err)
	}
	if r.Error {
		msg := r.Reason
		if r.Message != "" {
			msg += ": " + r.Message
		}
		return nil, fmt.Errorf("%s: %s", protocol.PublicIPSource, strings.TrimSpace(msg))
	}
	ip := net.ParseIP(r.IP)
	if ip == nil {
		return nil, errors.New(protocol.PublicIPSource + ": no IP address in the answer")
	}
	out := &protocol.PublicNetwork{City: clip(r.City), Region: clip(r.Region), Country: clip(r.CountryName),
		Timezone: clip(r.Timezone), ASN: clip(r.ASN), Org: clip(r.Org)}
	if len(r.CountryCode) == 2 && strings.ToUpper(r.CountryCode) == r.CountryCode {
		out.CountryCode = r.CountryCode
	}
	if r.Latitude != nil && r.Longitude != nil && *r.Latitude >= -90 && *r.Latitude <= 90 && *r.Longitude >= -180 && *r.Longitude <= 180 {
		out.Latitude, out.Longitude = r.Latitude, r.Longitude
	}
	if ip.To4() != nil {
		out.IPv4 = ip.String()
	} else {
		out.IPv6 = ip.String()
	}
	return out, nil
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
