package protocol

import (
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Alarm notification channels (SPEC §21): the hub itself sends alarms to
// ntfy, Pushover, a webhook (Slack, Teams or plain JSON) or email, so they
// reach phones while every admin Mac sleeps. Each hub talks only to the
// services its admins configure; nothing goes anywhere else.

const (
	ChannelNtfy     = "ntfy"
	ChannelPushover = "pushover"
	ChannelWebhook  = "webhook"
	ChannelEmail    = "email"

	WebhookSlack = "slack"
	WebhookTeams = "teams"
	WebhookJSON  = "json"

	SMTPStartTLS = "starttls"
	SMTPTLS      = "tls"

	MaxNotifyChannels = 20
	DefaultNtfyServer = "https://ntfy.sh"
)

// NotifyChannel is one destination. Secret fields (Token, UserKey,
// Password, URL) are write-only: the hub never returns them; an empty one in
// a PUT keeps the stored value. SecretsSet says which are stored.
type NotifyChannel struct {
	ID          string `json:"id,omitempty"` // set by the hub
	Name        string `json:"name"`
	Type        string `json:"type"`
	Enabled     bool   `json:"enabled"`
	MinSeverity string `json:"minSeverity"` // warning (everything) | critical
	Resolved    bool   `json:"resolved"`    // also send when an alarm clears

	// ntfy: server (default ntfy.sh) and topic; Token: an access token (optional).
	Server string `json:"server,omitempty"`
	Topic  string `json:"topic,omitempty"`
	// webhook: URL (secret: it grants posting) and the body format.
	Format string `json:"format,omitempty"`
	// email (SMTP)
	SMTPHost string   `json:"smtpHost,omitempty"`
	SMTPPort int      `json:"smtpPort,omitempty"`
	TLS      string   `json:"tls,omitempty"` // starttls | tls
	Username string   `json:"username,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`

	// Write-only secrets.
	Token    string `json:"token,omitempty"`    // ntfy access token, Pushover application token
	UserKey  string `json:"userKey,omitempty"`  // Pushover user or group key
	Password string `json:"password,omitempty"` // SMTP password
	URL      string `json:"url,omitempty"`      // webhook URL

	// Read-only.
	SecretsSet []string   `json:"secretsSet,omitempty"`
	URLHint    string     `json:"urlHint,omitempty"` // webhook: scheme://host only
	LastSentAt *time.Time `json:"lastSentAt,omitempty"`
	LastError  *string    `json:"lastError,omitempty"`
}

// NotifySettings is GET/PUT /api/v1/notify.
type NotifySettings struct {
	Channels []NotifyChannel `json:"channels"`
	// Available: false on a hub in offline mode (PADDOCK_OFFLINE).
	Available bool `json:"available"`
}

// NotifyTestRequest is POST /api/v1/notify/test.
type NotifyTestRequest struct {
	ID string `json:"id"`
}

// NotifyTestResult says whether the test message went out.
type NotifyTestResult struct {
	OK    bool    `json:"ok"`
	Error *string `json:"error,omitempty"`
}

var (
	ntfyTopicRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	pushoverKeyRe = regexp.MustCompile(`^[A-Za-z0-9]{30}$`)
	smtpHostRe    = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
)

// Validate checks a channel as an admin sends it. stored: the secrets the
// hub already has for this channel (an empty secret keeps them).
func (c NotifyChannel) Validate(stored map[string]bool) error {
	name := strings.TrimSpace(c.Name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n") {
		return fmt.Errorf("name: 1 to 64 characters")
	}
	if c.MinSeverity != SeverityWarning && c.MinSeverity != SeverityCritical {
		return fmt.Errorf("%s: minSeverity must be %q or %q", name, SeverityWarning, SeverityCritical)
	}
	has := func(field, v string) bool { return v != "" || stored[field] }
	switch c.Type {
	case ChannelNtfy:
		if !ntfyTopicRe.MatchString(c.Topic) {
			return fmt.Errorf("%s: topic: 1 to 64 letters, digits, - or _", name)
		}
		if c.Server != "" {
			if err := httpURL(c.Server, true); err != nil {
				return fmt.Errorf("%s: server: %v", name, err)
			}
		}
	case ChannelPushover:
		if !has("token", c.Token) || !has("userKey", c.UserKey) {
			return fmt.Errorf("%s: Pushover needs the application token and your user key", name)
		}
		for _, k := range []string{c.Token, c.UserKey} {
			if k != "" && !pushoverKeyRe.MatchString(k) {
				return fmt.Errorf("%s: Pushover keys are 30 letters and digits", name)
			}
		}
	case ChannelWebhook:
		if c.Format != WebhookSlack && c.Format != WebhookTeams && c.Format != WebhookJSON {
			return fmt.Errorf("%s: format must be slack, teams or json", name)
		}
		if !has("url", c.URL) {
			return fmt.Errorf("%s: the webhook URL is required", name)
		}
		if c.URL != "" {
			if err := httpURL(c.URL, false); err != nil {
				return fmt.Errorf("%s: url: %v", name, err)
			}
		}
	case ChannelEmail:
		if !smtpHostRe.MatchString(c.SMTPHost) {
			return fmt.Errorf("%s: SMTP server name", name)
		}
		if c.SMTPPort < 1 || c.SMTPPort > 65535 {
			return fmt.Errorf("%s: SMTP port 1-65535", name)
		}
		if c.TLS != SMTPStartTLS && c.TLS != SMTPTLS {
			return fmt.Errorf("%s: tls must be starttls or tls (mail is never sent unencrypted)", name)
		}
		if _, err := mail.ParseAddress(c.From); err != nil {
			return fmt.Errorf("%s: from address", name)
		}
		if len(c.To) == 0 || len(c.To) > 20 {
			return fmt.Errorf("%s: 1 to 20 recipients", name)
		}
		for _, t := range c.To {
			if _, err := mail.ParseAddress(t); err != nil || strings.ContainsAny(t, "\r\n") {
				return fmt.Errorf("%s: recipient %q", name, t)
			}
		}
		if strings.ContainsAny(c.Username+c.From, "\r\n") {
			return fmt.Errorf("%s: line breaks in a header", name)
		}
	default:
		return fmt.Errorf("%s: unknown channel type %q", name, c.Type)
	}
	return nil
}

// httpURL: https, or http only when allowHTTP (a self-hosted ntfy on the LAN).
func httpURL(s string, allowHTTP bool) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("not a URL")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return fmt.Errorf("must start with https://")
	}
	return nil
}
