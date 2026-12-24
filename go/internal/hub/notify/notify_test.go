package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type capture struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
}

func (c *capture) server(t *testing.T, code int) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.reqs = append(c.reqs, r)
		c.body = append(c.body, string(b))
		c.mu.Unlock()
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (c *capture) n() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.reqs) }

func newService(t *testing.T) *Service {
	s, err := New(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	s.HubName = "lab-hub"
	s.MachineName = func(context.Context, string) string { return "web-01" }
	s.AllowLocal = func() bool { return true } // the test servers are on loopback
	return s
}

func val(v float64) *float64 { return &v }

func fired(sev string) Event {
	since := time.Date(2026, 12, 17, 14, 2, 0, 0, time.UTC)
	return Event{Kind: "fired", MachineID: "m1", At: since,
		Alarm: protocol.Alarm{RuleID: "r1", MachineID: "m1", Metric: protocol.MetricDiskFreePercent, Op: "<", Threshold: 10, Severity: sev,
			State: protocol.AlarmFiring, Value: val(8.2), Since: since, FiredAt: &since}}
}

const fakePushover = "aaaaaaaaaabbbbbbbbbbcccccccccc" // secret-scan:allow (fake 30-character key)

func TestPutKeepsSecretsAndNeverReturnsThem(t *testing.T) {
	s := newService(t)
	out, err := s.Put([]protocol.NotifyChannel{{Name: "Phone", Type: protocol.ChannelPushover, Enabled: true, MinSeverity: "warning",
		Token: fakePushover, UserKey: fakePushover}})
	if err != nil {
		t.Fatal(err)
	}
	c := out.Channels[0]
	if c.ID == "" || c.Token != "" || c.UserKey != "" || len(c.SecretsSet) != 2 {
		t.Fatalf("returned %+v", c)
	}
	// Saving again without the secrets keeps them.
	c.Name = "My phone"
	if _, err := s.Put([]protocol.NotifyChannel{c}); err != nil {
		t.Fatal(err)
	}
	if s.channels[0].Token != fakePushover || s.channels[0].Name != "My phone" {
		t.Fatalf("stored %+v", s.channels[0])
	}
	if fi, _ := os.Stat(s.path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no Unix modes
		t.Fatalf("mode %v", fi.Mode())
	}
	again, err := New(filepath.Dir(s.path), false)
	if err != nil || len(again.channels) != 1 || again.channels[0].Token != fakePushover {
		t.Fatalf("reload: %v %+v", err, again.channels)
	}
	// A new channel without its secrets is refused.
	if _, err := s.Put([]protocol.NotifyChannel{{Name: "x", Type: protocol.ChannelPushover, MinSeverity: "warning"}}); err == nil {
		t.Fatal("pushover without keys accepted")
	}
}

// A stored secret never follows its channel to another server: the ntfy
// token and SMTP password are dropped when the destination changes, and
// kept for any other edit.
func TestSecretsStayWithTheirDestination(t *testing.T) {
	ntfy := protocol.NotifyChannel{Name: "ntfy", Type: protocol.ChannelNtfy, MinSeverity: "warning", Topic: "paddock-alerts",
		Server: "https://ntfy.example.com", Token: "tk_example0123456789"}
	email := protocol.NotifyChannel{Name: "Mail", Type: protocol.ChannelEmail, MinSeverity: "warning", SMTPHost: "smtp.example.com",
		SMTPPort: 587, TLS: protocol.SMTPStartTLS, Username: "alex", Password: "example-password", From: "hub@example.com", To: []string{"alex@example.com"}}
	push := protocol.NotifyChannel{Name: "Phone", Type: protocol.ChannelPushover, MinSeverity: "warning", Token: fakePushover, UserKey: fakePushover}
	hook := protocol.NotifyChannel{Name: "Chat", Type: protocol.ChannelWebhook, MinSeverity: "warning", Format: protocol.WebhookSlack,
		URL: "https://hooks.example.com/services/T000/B000/XXXX"}
	for _, tc := range []struct {
		name   string
		start  protocol.NotifyChannel
		edit   func(*protocol.NotifyChannel)
		secret func(protocol.NotifyChannel) string
		kept   bool
	}{
		{"ntfy topic", ntfy, func(c *protocol.NotifyChannel) { c.Topic = "other-topic" }, func(c protocol.NotifyChannel) string { return c.Token }, true},
		{"ntfy server spelled the same", ntfy, func(c *protocol.NotifyChannel) { c.Server = "https://NTFY.example.com/" }, func(c protocol.NotifyChannel) string { return c.Token }, true},
		{"ntfy server", ntfy, func(c *protocol.NotifyChannel) { c.Server = "https://ntfy.attacker.example" }, func(c protocol.NotifyChannel) string { return c.Token }, false},
		{"ntfy to the default server", ntfy, func(c *protocol.NotifyChannel) { c.Server = "" }, func(c protocol.NotifyChannel) string { return c.Token }, false},
		{"email recipients", email, func(c *protocol.NotifyChannel) { c.To = []string{"ops@example.com"} }, func(c protocol.NotifyChannel) string { return c.Password }, true},
		{"email TLS mode", email, func(c *protocol.NotifyChannel) { c.TLS = protocol.SMTPTLS }, func(c protocol.NotifyChannel) string { return c.Password }, true},
		{"email host", email, func(c *protocol.NotifyChannel) { c.SMTPHost = "smtp.attacker.example" }, func(c protocol.NotifyChannel) string { return c.Password }, false},
		{"email port", email, func(c *protocol.NotifyChannel) { c.SMTPPort = 2525 }, func(c protocol.NotifyChannel) string { return c.Password }, false},
		{"email user", email, func(c *protocol.NotifyChannel) { c.Username = "sam" }, func(c protocol.NotifyChannel) string { return c.Password }, false},
		{"pushover name", push, func(c *protocol.NotifyChannel) { c.Name = "My phone" }, func(c protocol.NotifyChannel) string { return c.Token + c.UserKey }, true},
		{"webhook format", hook, func(c *protocol.NotifyChannel) { c.Format = protocol.WebhookJSON }, func(c protocol.NotifyChannel) string { return c.URL }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newService(t)
			out, err := s.Put([]protocol.NotifyChannel{tc.start})
			if err != nil {
				t.Fatal(err)
			}
			c := out.Channels[0] // as the app has it: no secrets
			tc.edit(&c)
			if _, err := s.Put([]protocol.NotifyChannel{c}); err != nil {
				t.Fatal(err)
			}
			got := s.Settings().Channels[0]
			if has := tc.secret(s.channels[0]) != ""; has != tc.kept {
				t.Fatalf("secret kept=%v, want %v (secretsSet %v)", has, tc.kept, got.SecretsSet)
			}
			if !tc.kept && len(got.SecretsSet) != 0 {
				t.Fatalf("secretsSet %v", got.SecretsSet)
			}
		})
	}
	// Pushover needs its keys: entered again after a type change, not carried over.
	s := newService(t)
	out, _ := s.Put([]protocol.NotifyChannel{ntfy})
	c := out.Channels[0]
	c.Type, c.Server, c.Topic = protocol.ChannelPushover, "", ""
	if _, err := s.Put([]protocol.NotifyChannel{c}); err == nil {
		t.Fatal("the ntfy token became a Pushover token")
	}
}

func TestValidation(t *testing.T) {
	s := newService(t)
	bad := []protocol.NotifyChannel{
		{Name: "", Type: protocol.ChannelNtfy, Topic: "t", MinSeverity: "warning"},
		{Name: "n", Type: protocol.ChannelNtfy, Topic: "bad topic", MinSeverity: "warning"},
		{Name: "n", Type: protocol.ChannelNtfy, Topic: "t", MinSeverity: "info"},
		{Name: "n", Type: protocol.ChannelWebhook, Format: "slack", URL: "http://hooks.example/x", MinSeverity: "warning"},
		{Name: "n", Type: protocol.ChannelWebhook, Format: "xml", URL: "https://hooks.example/x", MinSeverity: "warning"},
		{Name: "n", Type: protocol.ChannelEmail, SMTPHost: "smtp.example", SMTPPort: 25, TLS: "none", From: "a@example.com", To: []string{"b@example.com"}, MinSeverity: "warning"},
		{Name: "n", Type: protocol.ChannelEmail, SMTPHost: "smtp.example", SMTPPort: 587, TLS: "starttls", From: "a@example.com", To: []string{"b@example.com\r\nBcc: x@evil.example"}, MinSeverity: "warning"},
		{Name: "n", Type: "sms", MinSeverity: "warning"},
	}
	for i, c := range bad {
		if _, err := s.Put([]protocol.NotifyChannel{c}); err == nil {
			t.Errorf("%d accepted: %+v", i, c)
		}
	}
	off, _ := New(t.TempDir(), true)
	if _, err := off.Put([]protocol.NotifyChannel{{Name: "n", Type: protocol.ChannelNtfy, Topic: "t", MinSeverity: "warning", Enabled: true}}); err == nil {
		t.Fatal("offline hub accepted an enabled channel")
	}
}

func TestNtfyPushoverAndWebhooks(t *testing.T) {
	var ntfy, po, slack, teams, js capture
	s := newService(t)
	s.PushoverURL = po.server(t, 200).URL
	ns, ss, ts, jss := ntfy.server(t, 200), slack.server(t, 200), teams.server(t, 200), js.server(t, 200)
	_, err := s.Put([]protocol.NotifyChannel{
		{Name: "ntfy", Type: protocol.ChannelNtfy, Server: ns.URL, Topic: "paddock-lab", Token: "tk_example", Enabled: true, MinSeverity: "warning"},
		{Name: "po", Type: protocol.ChannelPushover, Token: fakePushover, UserKey: fakePushover, Enabled: true, MinSeverity: "warning"},
		{Name: "slack", Type: protocol.ChannelWebhook, Format: "slack", URL: "https://placeholder", Enabled: true, MinSeverity: "warning"},
		{Name: "teams", Type: protocol.ChannelWebhook, Format: "teams", URL: "https://placeholder", Enabled: true, MinSeverity: "warning"},
		{Name: "json", Type: protocol.ChannelWebhook, Format: "json", URL: "https://placeholder", Enabled: true, MinSeverity: "warning", Resolved: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Test servers are plain http: point the stored webhook URLs at them directly.
	s.channels[2].URL, s.channels[3].URL, s.channels[4].URL = ss.URL+"/hook", ts.URL+"/hook", jss.URL+"/hook"
	ctx := context.Background()
	s.deliver(ctx, fired(protocol.SeverityCritical))
	s.deliver(ctx, Event{Kind: "resolved", MachineID: "m1", At: time.Now(), Alarm: fired(protocol.SeverityCritical).Alarm})

	var nb map[string]any
	json.Unmarshal([]byte(ntfy.body[0]), &nb)
	if nb["topic"] != "paddock-lab" || nb["priority"] != float64(5) || !strings.Contains(nb["title"].(string), "Critical: web-01 is low on disk space (8.2% free") ||
		ntfy.reqs[0].Header.Get("Authorization") != "Bearer tk_example" {
		t.Fatalf("ntfy %v %v", nb, ntfy.reqs[0].Header)
	}
	form, _ := url.ParseQuery(po.body[0])
	if form.Get("token") != fakePushover || form.Get("priority") != "1" || !strings.Contains(form.Get("message"), "since Dec 17 14:02 UTC") {
		t.Fatalf("pushover %v", form)
	}
	if !strings.HasPrefix(slack.body[0], `{"text":"*Critical: web-01`) {
		t.Fatalf("slack %s", slack.body[0])
	}
	if !strings.Contains(teams.body[0], "application/vnd.microsoft.card.adaptive") || !strings.Contains(teams.body[0], `"color":"Attention"`) {
		t.Fatalf("teams %s", teams.body[0])
	}
	// Only the JSON webhook asked for "resolved".
	if ntfy.n() != 1 || po.n() != 1 || slack.n() != 1 || teams.n() != 1 || js.n() != 2 {
		t.Fatalf("counts ntfy %d po %d slack %d teams %d json %d", ntfy.n(), po.n(), slack.n(), teams.n(), js.n())
	}
	var jb map[string]any
	json.Unmarshal([]byte(js.body[1]), &jb)
	if jb["event"] != "resolved" || jb["machine"] != "web-01" || jb["metric"] != "diskFreePercent" {
		t.Fatalf("json %v", jb)
	}
	if st := s.Settings().Channels[0]; st.LastSentAt == nil || st.LastError != nil {
		t.Fatalf("status %+v", st)
	}
}

func TestSeverityFilterAndDisabled(t *testing.T) {
	var c capture
	s := newService(t)
	srv := c.server(t, 200)
	s.Put([]protocol.NotifyChannel{
		{Name: "critical only", Type: protocol.ChannelNtfy, Server: srv.URL, Topic: "a", Enabled: true, MinSeverity: "critical"},
		{Name: "off", Type: protocol.ChannelNtfy, Server: srv.URL, Topic: "b", Enabled: false, MinSeverity: "warning"},
	})
	s.deliver(context.Background(), fired(protocol.SeverityWarning))
	if c.n() != 0 {
		t.Fatalf("sent %d", c.n())
	}
	s.deliver(context.Background(), fired(protocol.SeverityCritical))
	if c.n() != 1 {
		t.Fatalf("sent %d", c.n())
	}
}

func TestRateLimitSummarizes(t *testing.T) {
	var c capture
	s := newService(t)
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	srv := c.server(t, 200)
	s.Put([]protocol.NotifyChannel{{Name: "n", Type: protocol.ChannelNtfy, Server: srv.URL, Topic: "a", Enabled: true, MinSeverity: "warning"}})
	for i := 0; i < 25; i++ {
		s.deliver(context.Background(), fired(protocol.SeverityWarning))
	}
	if c.n() != perMinute {
		t.Fatalf("sent %d", c.n())
	}
	s.flushDropped(context.Background())
	if c.n() != perMinute+1 || !strings.Contains(c.body[perMinute], "5 more alarm notifications") {
		t.Fatalf("summary: %d %s", c.n(), c.body[len(c.body)-1])
	}
}

func TestErrorsDontRevealTheWebhookURL(t *testing.T) {
	var c capture
	s := newService(t)
	srv := c.server(t, 403)
	s.Put([]protocol.NotifyChannel{{Name: "w", Type: protocol.ChannelWebhook, Format: "json", URL: "https://placeholder", Enabled: true, MinSeverity: "warning"}})
	s.channels[0].URL = srv.URL + "/services/T000/B000/secret-part"
	err := s.Test(context.Background(), s.channels[0].ID)
	if err == nil || strings.Contains(err.Error(), "secret-part") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("%v", err)
	}
	if st := s.Settings().Channels[0]; st.LastError == nil || strings.Contains(*st.LastError, "secret-part") || st.URLHint == "" || strings.Contains(st.URLHint, "secret") {
		t.Fatalf("%+v", st)
	}
}

func TestEmail(t *testing.T) {
	s := newService(t)
	var got []byte
	s.SendMail = func(c protocol.NotifyChannel, msg []byte) error { got = msg; return nil }
	s.Put([]protocol.NotifyChannel{{Name: "mail", Type: protocol.ChannelEmail, SMTPHost: "smtp.example.com", SMTPPort: 587, TLS: "starttls",
		Username: "alerts", Password: "pw-example", From: "Paddock <alerts@example.com>", To: []string{"ops@example.com"}, Enabled: true, MinSeverity: "warning"}})
	s.deliver(context.Background(), fired(protocol.SeverityCritical))
	m := string(got)
	for _, want := range []string{"From: Paddock <alerts@example.com>\r\n", "To: ops@example.com\r\n", "Subject: Critical: web-01 is low", "Auto-Submitted: auto-generated", "web-01 is low on disk space"} {
		if !strings.Contains(m, want) {
			t.Errorf("missing %q in %q", want, m)
		}
	}
	if strings.Contains(m, "pw-example") {
		t.Fatal("password in the message")
	}
	// A hostile machine name can't add headers.
	s.MachineName = func(context.Context, string) string { return "web\r\nBcc: victim@example.com" }
	s.deliver(context.Background(), fired(protocol.SeverityCritical))
	if strings.Contains(string(got), "\r\nBcc:") {
		t.Fatalf("header injection: %q", got)
	}
}

func TestEnqueueIgnoresOtherEventsAndOffline(t *testing.T) {
	s := newService(t)
	s.Enqueue(Event{Kind: "acknowledged"})
	off, _ := New(t.TempDir(), true)
	off.Enqueue(fired("critical"))
	if len(s.queue) != 0 || len(off.queue) != 0 {
		t.Fatal("queued")
	}
}

// A vault access request reaches every enabled channel (whatever its
// severity filter), with the device's name and a short key id only.
func TestVaultRequest(t *testing.T) {
	var c capture
	s := newService(t)
	srv := c.server(t, 200)
	s.Put([]protocol.NotifyChannel{
		{Name: "critical only", Type: protocol.ChannelNtfy, Server: srv.URL, Topic: "a", Enabled: true, MinSeverity: "critical"},
		{Name: "off", Type: protocol.ChannelNtfy, Server: srv.URL, Topic: "b", Enabled: false, MinSeverity: "warning"},
	})
	s.deliver(context.Background(), Event{Kind: KindVaultRequest, Device: "Alex's\n iPhone", KeyID: "417f2c30990867ca1839e5b6ae927999", At: time.Now()})
	if c.n() != 1 {
		t.Fatalf("sent %d", c.n())
	}
	var got map[string]any
	json.Unmarshal([]byte(c.body[0]), &got)
	if got["title"] != "Vault: Alex's iPhone asks for access on lab-hub" || !strings.Contains(got["message"].(string), "admin key 417f2c30)") ||
		strings.Contains(got["message"].(string), "417f2c30990867ca") {
		t.Fatalf("message %v", got)
	}
	// Enqueue accepts it.
	s.Enqueue(Event{Kind: KindVaultRequest, Device: "x"})
	if len(s.queue) != 1 {
		t.Fatal("not queued")
	}
}
