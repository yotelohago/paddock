package discovery

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/settings"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestFromListenAndTXT(t *testing.T) {
	s, ok := FromListen("127.0.0.1:8080", "hub_1", "9f3a12bc0000000000000000000000000000000000000000000000000000beef", "mini-01.local")
	if !ok || !s.LocalOnly || s.Port != 8080 || s.Name != "Paddock hub on mini-01" {
		t.Fatalf("%+v", s)
	}
	if s2, _ := FromListen(":8443", "h", "", "x"); s2.LocalOnly || s2.Port != 8443 {
		t.Fatalf("%+v", s2)
	}
	if _, ok := FromListen("nonsense", "h", "", "x"); ok {
		t.Fatal("bad listen accepted")
	}
	txt := s.TXT()
	if len(txt) != 4 || txt[2] != "fp=9f3a12bc0000000000000000000000000000000000000000000000000000beef" || txt[3] != "tls=1" {
		t.Fatalf("%v", txt)
	}
	if got := EncodeTXT([]string{"v=1", "id=x"}); !bytes.Equal(got, []byte("\x03v=1\x04id=x")) {
		t.Fatalf("%q", got)
	}
}

func TestInstanceName(t *testing.T) {
	for _, c := range []struct{ hub, host, want string }{
		{"", "mini-01.local", "Paddock hub on mini-01"},
		{"  ", "mini-01", "Paddock hub on mini-01"},
		{"Home Lab", "mini-01.local", "Home Lab"},
		{"Lab 2.0 (rack)", "x", "Lab 2.0 (rack)"},
		// 64 characters fit the hub's name, 63 bytes the DNS label: cut between characters.
		{strings.Repeat("é", 40), "x", strings.Repeat("é", 31)},
		{strings.Repeat("a", 62) + " b", "x", strings.Repeat("a", 62)},
	} {
		if got := InstanceName(c.hub, c.host); got != c.want {
			t.Errorf("InstanceName(%q, %q) = %q, want %q", c.hub, c.host, got, c.want)
		}
	}
}

// fakeMDNS records announcements: each runs until its context is done, as
// the platform ones do, and is withdrawn when it returns.
type fakeMDNS struct {
	mu     sync.Mutex
	live   []string // announced and not withdrawn, in order
	events chan string
	fail   error // returned at once instead of announcing
}

func newFakeMDNS() *fakeMDNS { return &fakeMDNS{events: make(chan string, 32)} }

func (f *fakeMDNS) announce(ctx context.Context, s Service) error {
	f.mu.Lock()
	if f.fail != nil {
		err := f.fail
		f.mu.Unlock()
		f.events <- "failed " + s.Name
		return err
	}
	f.live = append(f.live, s.Name)
	f.mu.Unlock()
	f.events <- "announce " + s.Name
	<-ctx.Done()
	f.mu.Lock()
	f.live = slices.DeleteFunc(f.live, func(n string) bool { return n == s.Name })
	f.mu.Unlock()
	f.events <- "withdraw " + s.Name
	return nil
}

func (f *fakeMDNS) next(t *testing.T) string {
	t.Helper()
	select {
	case e := <-f.events:
		return e
	case <-time.After(5 * time.Second):
		t.Fatal("no announcement event")
		return ""
	}
}

func (f *fakeMDNS) quiet(t *testing.T) {
	t.Helper()
	select {
	case e := <-f.events:
		t.Fatalf("unexpected %q", e)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestAnnouncerRenames(t *testing.T) {
	f := newFakeMDNS()
	svc, _ := FromListen(":8443", "hub_1", "9f3a12bc", "mini-01.local")
	a := newAnnouncer(svc, "mini-01.local", "", f.announce)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { a.Run(ctx); close(stopped) }()

	if e := f.next(t); e != "announce Paddock hub on mini-01" {
		t.Fatal(e)
	}
	// Named: the old name is withdrawn before the new one is announced.
	a.SetHubName("Home Lab")
	if e := f.next(t); e != "withdraw Paddock hub on mini-01" {
		t.Fatal(e)
	}
	if e := f.next(t); e != "announce Home Lab" {
		t.Fatal(e)
	}
	// A settings change that keeps the name doesn't announce again.
	a.SetHubName("Home Lab")
	f.quiet(t)
	// Renamed, then the name removed: back to the host's.
	a.SetHubName("Office")
	for _, want := range []string{"withdraw Home Lab", "announce Office"} {
		if e := f.next(t); e != want {
			t.Fatalf("got %q, want %q", e, want)
		}
	}
	a.SetHubName("")
	for _, want := range []string{"withdraw Office", "announce Paddock hub on mini-01"} {
		if e := f.next(t); e != want {
			t.Fatalf("got %q, want %q", e, want)
		}
	}
	// Only one announcement at a time, and none after the hub stops.
	f.mu.Lock()
	if len(f.live) != 1 {
		t.Fatalf("live: %v", f.live)
	}
	f.mu.Unlock()
	cancel()
	<-stopped
	if e := f.next(t); e != "withdraw Paddock hub on mini-01" {
		t.Fatal(e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.live) != 0 {
		t.Fatalf("still announced: %v", f.live)
	}
}

func TestAnnouncerStartsNamedAndRetriesAfterAFailure(t *testing.T) {
	f := newFakeMDNS()
	f.fail = errors.New("Avahi not running")
	a := newAnnouncer(Service{Port: 8443, HubID: "h"}, "pc", "Cloud Lab", f.announce)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	if e := f.next(t); e != "failed Cloud Lab" {
		t.Fatal(e)
	}
	f.quiet(t) // no retry loop
	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	a.SetHubName("Cloud Lab 2")
	if e := f.next(t); e != "announce Cloud Lab 2" {
		t.Fatal(e)
	}
}

// The hub's settings store calls back with every saved change; server.Run
// passes the name to the announcer from there.
func TestAnnouncerFollowsHubSettings(t *testing.T) {
	f := newFakeMDNS()
	var a *Announcer
	store, err := settings.Open(t.TempDir(), protocol.DefaultHubSettings(), func(h protocol.HubSettings) { a.SetHubName(h.HubName()) })
	if err != nil {
		t.Fatal(err)
	}
	a = newAnnouncer(Service{Port: 8443, HubID: "h"}, "mini-01", store.Get().HubName(), f.announce)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	if e := f.next(t); e != "announce Paddock hub on mini-01" {
		t.Fatal(e)
	}
	h := store.Get()
	name := "Home Lab"
	h.Name = &name
	if err := store.Put(h); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"withdraw Paddock hub on mini-01", "announce Home Lab"} {
		if e := f.next(t); e != want {
			t.Fatalf("got %q, want %q", e, want)
		}
	}
}
