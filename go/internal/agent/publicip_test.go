package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Real answers' shape (values are documentation examples).
const ipapiV4 = `{"ip":"198.51.100.23","network":"198.51.100.0/24","version":"IPv4","city":"Springfield","region":"Example Region","region_code":"ER","country":"EX","country_name":"Exampleland","country_code":"EX","continent_code":"EU","postal":"00000","latitude":40.4168,"longitude":-3.7038,"timezone":"Europe/Madrid","utc_offset":"+0100","asn":"AS64496","org":"Example Networks"}`
const ipapiV6 = `{"ip":"2001:db8:85a3::8a2e:370:7334","version":"IPv6","city":"Springfield","country_name":"Exampleland","country_code":"EX","latitude":40.4,"longitude":-3.7,"asn":"AS64496","org":"Example Networks"}`

func TestParseIPAPI(t *testing.T) {
	p, err := ParseIPAPI([]byte(ipapiV4))
	if err != nil {
		t.Fatal(err)
	}
	if p.IPv4 != "198.51.100.23" || p.IPv6 != "" || p.City != "Springfield" || p.Country != "Exampleland" || p.CountryCode != "EX" ||
		*p.Latitude != 40.4168 || *p.Longitude != -3.7038 || p.ASN != "AS64496" || p.Org != "Example Networks" || p.Timezone != "Europe/Madrid" {
		t.Fatalf("%+v", p)
	}
	if p6, err := ParseIPAPI([]byte(ipapiV6)); err != nil || p6.IPv6 != "2001:db8:85a3::8a2e:370:7334" || p6.IPv4 != "" {
		t.Fatalf("%+v %v", p6, err)
	}
	for _, bad := range []string{`{"error":true,"reason":"RateLimited","message":"slow down"}`, `{"ip":"nope"}`, `<html>`, `{"ip":"198.51.100.1","latitude":123,"longitude":5,"country_code":"exx"}`} {
		p, err := ParseIPAPI([]byte(bad))
		if strings.Contains(bad, `"latitude":123`) {
			if err != nil || p.Latitude != nil || p.CountryCode != "" {
				t.Errorf("out-of-range values kept: %+v %v", p, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := ParseIPAPI([]byte(`{"error":true,"reason":"RateLimited"}`)); err == nil || !strings.Contains(err.Error(), "RateLimited") {
		t.Errorf("error = %v", err)
	}
}

func TestPublicIPLookup(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	server := func(body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if !strings.HasPrefix(r.Header.Get("User-Agent"), "paddock-agent/") || r.URL.Path != "/json/" {
				t.Errorf("request %s %q", r.URL.Path, r.Header.Get("User-Agent"))
			}
			if fail.Load() {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Write([]byte(body))
		}))
	}
	v4, v6 := server(ipapiV4), server(ipapiV6)
	defer v4.Close()
	defer v6.Close()
	origEP := publicIPEndpoint
	publicIPEndpoint = "http://lookup.test/json/"
	t.Cleanup(func() { publicIPEndpoint = origEP })

	p := &publicIPLookup{}
	// IPv4 dials reach one test server, IPv6 dials the other.
	p.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		addr := v4.Listener.Addr().String()
		if network == "tcp6" {
			addr = v6.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	if got := p.forInventory(context.Background(), now); got != nil || calls.Load() != 0 {
		t.Fatal("off: no lookup, nothing reported")
	}
	if !p.set(true) || p.set(true) {
		t.Fatal("set reports changes only")
	}
	got := p.forInventory(context.Background(), now)
	if got == nil || got.IPv4 != "198.51.100.23" || got.IPv6 != "2001:db8:85a3::8a2e:370:7334" || got.City != "Springfield" || got.Source != "ipapi.co" || !got.CheckedAt.Equal(now) {
		t.Fatalf("%+v", got)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d (one per family)", calls.Load())
	}
	// Fresh for 6 h: no new lookup.
	p.forInventory(context.Background(), now.Add(5*time.Hour))
	if calls.Load() != 2 {
		t.Fatalf("calls = %d within 6 h", calls.Load())
	}
	// Stale and failing: previous answer kept, with the error; retry after an hour.
	fail.Store(true)
	got = p.forInventory(context.Background(), now.Add(7*time.Hour))
	if got == nil || got.City != "Springfield" || !strings.Contains(got.Error, "429") {
		t.Fatalf("%+v", got)
	}
	n := calls.Load()
	p.forInventory(context.Background(), now.Add(7*time.Hour+30*time.Minute))
	if calls.Load() != n {
		t.Fatal("retried before an hour")
	}
	fail.Store(false)
	if got = p.forInventory(context.Background(), now.Add(8*time.Hour+time.Minute)); got.Error != "" {
		t.Fatalf("%+v", got)
	}
	// Off again: dropped.
	p.set(false)
	if p.forInventory(context.Background(), now.Add(9*time.Hour)) != nil {
		t.Fatal("off must drop the answer")
	}
}
