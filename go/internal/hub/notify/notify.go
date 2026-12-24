// Package notify sends alarms from the hub to the channels its admins set up
// (SPEC §21): ntfy, Pushover, a webhook (Slack, Teams, JSON) or email. It
// never blocks the alarm sweep: events are queued, sent by one worker with
// retries, and limited per channel. Secrets live in <data>/notify.json (0600),
// are never returned to admins and never logged.
package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Event is one alarm change worth telling people about, or a device asking
// for vault access (KindVaultRequest: Device and KeyID, nothing secret).
type Event struct {
	Kind      string // fired | resolved | vault.request
	Alarm     protocol.Alarm
	MachineID string
	At        time.Time
	Device    string
	KeyID     string
	// Message: a script's message from POST /api/v1/notify (KindMessage).
	Message *protocol.Notification
}

// KindVaultRequest: a device asked for access to the vault (SPEC §17).
const KindVaultRequest = "vault.request"

// KindMessage: a message sent through the notification API.
const KindMessage = "message"

const (
	perMinute = 20  // messages per channel per minute; the rest are counted and summarized
	queueSize = 500 // events waiting; beyond that new ones are dropped (and logged)
)

type Service struct {
	// MachineName gives a machine's display name (for the message).
	MachineName func(ctx context.Context, id string) string
	HubName     string
	Now         func() time.Time
	// Endpoints and transport (tests override).
	PushoverURL string
	HTTP        *http.Client
	SendMail    func(c protocol.NotifyChannel, msg []byte) error
	// AllowLocal: the owner lets notifications reach this machine and the
	// local network (HubSettings.notifyLocalNetwork); nil: they may not.
	AllowLocal func() bool

	path    string
	offline bool
	queue   chan Event

	mu       sync.Mutex
	channels []protocol.NotifyChannel // with secrets
	status   map[string]*chanStatus
}

type chanStatus struct {
	lastSent    *time.Time
	lastError   *string
	windowStart time.Time
	sent        int
	dropped     int
}

func New(dir string, offline bool) (*Service, error) {
	s := &Service{path: filepath.Join(dir, "notify.json"), offline: offline, queue: make(chan Event, queueSize),
		Now: time.Now, PushoverURL: "https://api.pushover.net/1/messages.json",
		status: map[string]*chanStatus{}, MachineName: func(context.Context, string) string { return "" }}
	s.HTTP = s.httpClient()
	s.SendMail = s.smtpSend
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	var v struct {
		Channels []protocol.NotifyChannel `json:"channels"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("notify.json: %w", err)
	}
	s.channels = v.Channels
	return s, nil
}

func (s *Service) Available() bool { return !s.offline }

// Settings returns the channels without their secrets.
func (s *Service) Settings() protocol.NotifySettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]protocol.NotifyChannel, 0, len(s.channels))
	for _, c := range s.channels {
		out = append(out, s.public(c))
	}
	return protocol.NotifySettings{Channels: out, Available: !s.offline}
}

func (s *Service) public(c protocol.NotifyChannel) protocol.NotifyChannel {
	p := c
	p.SecretsSet = secretsSet(c)
	if c.URL != "" {
		if u, err := url.Parse(c.URL); err == nil {
			p.URLHint = u.Scheme + "://" + u.Host
		}
	}
	p.Token, p.UserKey, p.Password, p.URL = "", "", "", ""
	if st := s.status[c.ID]; st != nil {
		p.LastSentAt, p.LastError = st.lastSent, st.lastError
	}
	return p
}

func secretsSet(c protocol.NotifyChannel) []string {
	var out []string
	for _, f := range []struct{ name, v string }{{"token", c.Token}, {"userKey", c.UserKey}, {"password", c.Password}, {"url", c.URL}} {
		if f.v != "" {
			out = append(out, f.name)
		}
	}
	return out
}

// Put replaces the channels. A channel with a known id keeps its stored
// secrets where the new one leaves them empty, unless it now points
// somewhere else (sameDestination); one without an id is new.
func (s *Service) Put(in []protocol.NotifyChannel) (protocol.NotifySettings, error) {
	if s.offline && slices.ContainsFunc(in, func(c protocol.NotifyChannel) bool { return c.Enabled }) {
		return protocol.NotifySettings{}, errors.New("this hub runs in offline mode (PADDOCK_OFFLINE): it doesn't send notifications")
	}
	if len(in) > protocol.MaxNotifyChannels {
		return protocol.NotifySettings{}, fmt.Errorf("at most %d channels", protocol.MaxNotifyChannels)
	}
	s.mu.Lock()
	old := map[string]protocol.NotifyChannel{}
	for _, c := range s.channels {
		old[c.ID] = c
	}
	s.mu.Unlock()
	out := make([]protocol.NotifyChannel, 0, len(in))
	for _, c := range in {
		prev, known := old[c.ID]
		if !known {
			c.ID = newID()
		}
		// Stored secrets stay only with the party they were entered for: a
		// channel pointed somewhere else needs them entered again.
		kept := known && prev.Type == c.Type && sameDestination(prev, c)
		stored := map[string]bool{}
		if kept {
			for _, f := range secretsSet(prev) {
				stored[f] = true
			}
		}
		if err := c.Validate(stored); err != nil {
			return protocol.NotifySettings{}, err
		}
		if kept {
			c.Token, c.UserKey, c.Password, c.URL = keep(c.Token, prev.Token), keep(c.UserKey, prev.UserKey), keep(c.Password, prev.Password), keep(c.URL, prev.URL)
		}
		c.Name = strings.TrimSpace(c.Name)
		c.SecretsSet, c.URLHint, c.LastSentAt, c.LastError = nil, "", nil, nil
		if c.Type == protocol.ChannelNtfy && c.Server == "" {
			c.Server = protocol.DefaultNtfyServer
		}
		out = append(out, c)
	}
	b, _ := json.MarshalIndent(map[string]any{"channels": out}, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return protocol.NotifySettings{}, err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return protocol.NotifySettings{}, err
	}
	s.mu.Lock()
	s.channels = out
	s.mu.Unlock()
	return s.Settings(), nil
}

// sameDestination: whether a channel's stored secrets would still go where
// they were entered for. ntfy: the same server (the token is an account's
// there; another topic on it is fine). Email: the same SMTP server, port and
// user (the password is that user's). Pushover's keys only ever go to
// Pushover, and a webhook's URL is both its secret and its destination.
func sameDestination(prev, next protocol.NotifyChannel) bool {
	switch next.Type {
	case protocol.ChannelNtfy:
		return strings.EqualFold(ntfyServer(prev.Server), ntfyServer(next.Server))
	case protocol.ChannelEmail:
		return strings.EqualFold(prev.SMTPHost, next.SMTPHost) && prev.SMTPPort == next.SMTPPort && prev.Username == next.Username
	}
	return true
}

func ntfyServer(s string) string {
	if s == "" {
		return protocol.DefaultNtfyServer
	}
	return strings.TrimRight(s, "/")
}

func keep(v, prev string) string {
	if v == "" {
		return prev
	}
	return v
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return "ch_" + hex.EncodeToString(b)
}

// Enqueue hands an alarm change to the worker; it never blocks.
func (s *Service) Enqueue(e Event) {
	if s.offline || (e.Kind != "fired" && e.Kind != "resolved" && e.Kind != KindVaultRequest && e.Kind != KindMessage) {
		return
	}
	if e.Kind == KindMessage && e.Message == nil {
		return
	}
	select {
	case s.queue <- e:
	default:
		slog.Warn("notifications: queue full, dropping an alarm notification", "machine", e.MachineID, "rule", e.Alarm.RuleID)
	}
}

// Run sends queued events until ctx ends, and summarizes what the rate limit held back.
func (s *Service) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-s.queue:
			s.deliver(ctx, e)
		case <-tick.C:
			s.flushDropped(ctx)
		}
	}
}

func (s *Service) deliver(ctx context.Context, e Event) {
	m := s.compose(ctx, e)
	s.mu.Lock()
	targets := []protocol.NotifyChannel{}
	for _, c := range s.channels {
		if wants(c, e) {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()
	for _, c := range targets {
		if !s.allow(c.ID) {
			continue
		}
		s.sendWithRetry(ctx, c, m)
	}
}

func wants(c protocol.NotifyChannel, e Event) bool {
	if !c.Enabled {
		return false
	}
	// Access requests go to every enabled channel: someone has to allow or deny them.
	if e.Kind == KindVaultRequest {
		return true
	}
	// Script messages: channels set to critical alarms only get critical ones.
	if e.Kind == KindMessage {
		return e.Message != nil && (c.MinSeverity != protocol.SeverityCritical || e.Message.Priority == protocol.PriorityCritical)
	}
	if c.MinSeverity == protocol.SeverityCritical && e.Alarm.Severity != protocol.SeverityCritical {
		return false
	}
	return e.Kind == "fired" || (e.Kind == "resolved" && c.Resolved)
}

// Recipients is how many channels would get e now (enabled and wanting it).
func (s *Service) Recipients(e Event) int {
	if s.offline {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.channels {
		if wants(c, e) {
			n++
		}
	}
	return n
}

// allow counts a message against the channel's minute; over the limit it is dropped and counted.
func (s *Service) allow(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stat(id)
	now := s.Now()
	if now.Sub(st.windowStart) >= time.Minute {
		st.windowStart, st.sent = now, 0
	}
	if st.sent >= perMinute {
		st.dropped++
		return false
	}
	st.sent++
	return true
}

func (s *Service) stat(id string) *chanStatus {
	st := s.status[id]
	if st == nil {
		st = &chanStatus{}
		s.status[id] = st
	}
	return st
}

func (s *Service) flushDropped(ctx context.Context) {
	s.mu.Lock()
	var todo []struct {
		c protocol.NotifyChannel
		n int
	}
	for _, c := range s.channels {
		if st := s.status[c.ID]; st != nil && st.dropped > 0 && c.Enabled {
			todo = append(todo, struct {
				c protocol.NotifyChannel
				n int
			}{c, st.dropped})
			st.dropped = 0
		}
	}
	s.mu.Unlock()
	for _, t := range todo {
		s.sendWithRetry(ctx, t.c, message{Title: fmt.Sprintf("%d more alarm notifications", t.n), Critical: true, At: s.Now(),
			Body: fmt.Sprintf("%s held back %d alarm notifications in the last minute to avoid flooding this channel. Open Paddock to see every alarm.", s.hubLabel(), t.n)})
	}
}

func (s *Service) sendWithRetry(ctx context.Context, c protocol.NotifyChannel, m message) {
	var err error
	for i, wait := range []time.Duration{0, 2 * time.Second, 10 * time.Second} {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if err = s.send(ctx, c, m); err == nil {
			break
		}
		slog.Info("notification not sent", "channel", c.Name, "type", c.Type, "attempt", i+1, "err", err)
	}
	s.record(c.ID, err)
}

func (s *Service) record(id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stat(id)
	if err != nil {
		e := err.Error()
		st.lastError = &e
		return
	}
	now := s.Now()
	st.lastSent, st.lastError = &now, nil
}

// Test sends a test message to one channel now and reports the outcome.
func (s *Service) Test(ctx context.Context, id string) error {
	if s.offline {
		return errors.New("this hub runs in offline mode: it doesn't send notifications")
	}
	s.mu.Lock()
	i := slices.IndexFunc(s.channels, func(c protocol.NotifyChannel) bool { return c.ID == id })
	var c protocol.NotifyChannel
	if i >= 0 {
		c = s.channels[i]
	}
	s.mu.Unlock()
	if i < 0 {
		return errors.New("no such channel (save it first)")
	}
	err := s.send(ctx, c, message{Title: "Paddock test notification", At: s.Now(),
		Body: fmt.Sprintf("Alarms from %s will arrive here like this.", s.hubLabel())})
	s.record(id, err)
	return err
}

func (s *Service) hubLabel() string {
	if s.HubName != "" {
		return "Paddock hub " + s.HubName
	}
	return "Your Paddock hub"
}
