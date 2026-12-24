package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// message is what every channel renders in its own way.
type message struct {
	Title, Body string
	Critical    bool
	Resolved    bool
	At          time.Time
	// For the JSON webhook.
	Event     string
	Severity  string
	Machine   string
	MachineID string
	Metric    string
	Value     *float64
	Threshold float64
	// Script messages (KindMessage).
	Priority string
	Group    string
	Markdown bool
}

func (s *Service) compose(ctx context.Context, e Event) message {
	if e.Kind == KindVaultRequest {
		return s.composeVaultRequest(e)
	}
	if e.Kind == KindMessage && e.Message != nil {
		return composeMessage(*e.Message)
	}
	a := e.Alarm
	name := strings.Join(strings.Fields(s.MachineName(ctx, e.MachineID)), " ")
	if len(name) > 100 {
		name = name[:100]
	}
	if name == "" {
		name = e.MachineID
	}
	what := describe(a)
	m := message{Critical: a.Severity == protocol.SeverityCritical, Resolved: e.Kind == "resolved", At: e.At, Event: e.Kind,
		Severity: a.Severity, Machine: name, MachineID: e.MachineID, Metric: a.Metric, Value: a.Value, Threshold: a.Threshold}
	if m.Resolved {
		m.Title = fmt.Sprintf("Resolved: %s", name)
		m.Body = fmt.Sprintf("%s is fine again (was: %s). %s.", name, what, s.hubLabel())
	} else {
		sev := "Warning"
		if m.Critical {
			sev = "Critical"
		}
		m.Title = fmt.Sprintf("%s: %s %s", sev, name, what)
		since := a.Since
		if a.FiredAt != nil {
			since = *a.FiredAt
		}
		m.Body = fmt.Sprintf("%s %s since %s UTC. %s.", name, what, since.UTC().Format("Jan 2 15:04"), s.hubLabel())
	}
	return m
}

// composeMessage: a script's own title and text; the machine's name and
// the group say where it comes from.
func composeMessage(n protocol.Notification) message {
	title := n.Title
	if n.Group != "" {
		title = "[" + n.Group + "] " + title
	}
	body := n.Message
	if n.MachineName != "" {
		body += "\n\n— " + n.MachineName
	}
	return message{Title: title, Body: body, Critical: n.Priority == protocol.PriorityCritical, At: n.At, Event: KindMessage,
		Severity: n.Priority, Machine: n.MachineName, MachineID: n.MachineID, Priority: n.Priority, Group: n.Group, Markdown: true}
}

// composeVaultRequest: the device's name and a short key id, nothing else.
func (s *Service) composeVaultRequest(e Event) message {
	name := strings.Join(strings.Fields(e.Device), " ")
	if len(name) > 100 {
		name = name[:100]
	}
	if name == "" {
		name = "A device"
	}
	key := e.KeyID
	if len(key) > 8 {
		key = key[:8]
	}
	hub := "your hub"
	if s.HubName != "" {
		hub = s.HubName
	}
	return message{Event: KindVaultRequest, Machine: name, At: e.At,
		Title: fmt.Sprintf("Vault: %s asks for access on %s", name, hub),
		Body: fmt.Sprintf("%s (admin key %s) asks for access to the vault on %s. Open Paddock on a device that has the vault open to allow or deny it.",
			name, key, s.hubLabel())}
}

// describe says what the alarm is about, in a few words.
func describe(a protocol.Alarm) string {
	v := 0.0
	if a.Value != nil {
		v = *a.Value
	}
	target := ""
	if a.Target != nil {
		target = *a.Target
	}
	switch a.Metric {
	case protocol.MetricOffline:
		return "is offline"
	case protocol.MetricLoadPerCore:
		return fmt.Sprintf("has a high load (%.1f per core, limit %g)", v, a.Threshold)
	case protocol.MetricMemoryPressure:
		return "is under memory pressure"
	case protocol.MetricDiskFreePercent:
		return fmt.Sprintf("is low on disk space (%.1f%% free, limit %g%%)", v, a.Threshold)
	case protocol.MetricDiskFreeGB:
		return fmt.Sprintf("is low on disk space (%.1f GB free, limit %g GB)", v, a.Threshold)
	case protocol.MetricPendingUpdates:
		return fmt.Sprintf("has %d pending updates", int(v))
	case protocol.MetricService:
		return fmt.Sprintf("has a problem with the service %s", target)
	case protocol.MetricPort:
		return fmt.Sprintf("isn't answering on %s", target)
	case protocol.MetricFileAge:
		return fmt.Sprintf("has a stale file %s", target)
	case protocol.MetricTemperature:
		return fmt.Sprintf("is running hot (CPU %.0f °C, limit %g °C)", v, a.Threshold)
	}
	return fmt.Sprintf("crossed %s %s %g", a.Metric, a.Op, a.Threshold)
}

func (s *Service) send(ctx context.Context, c protocol.NotifyChannel, m message) error {
	switch c.Type {
	case protocol.ChannelNtfy:
		return s.ntfy(ctx, c, m)
	case protocol.ChannelPushover:
		return s.pushover(ctx, c, m)
	case protocol.ChannelWebhook:
		return s.webhook(ctx, c, m)
	case protocol.ChannelEmail:
		return s.SendMail(c, emailMessage(c, m, s.Now()))
	}
	return fmt.Errorf("unknown channel type %q", c.Type)
}

func (s *Service) post(ctx context.Context, rawURL, contentType string, body []byte, header http.Header) error {
	req, err := http.NewRequestWithContext(ctx, "POST", rawURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid URL")
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		// Never echo the URL: for webhooks it's the secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("couldn't reach %s: %v", hostOf(rawURL), ue.Err)
		}
		return fmt.Errorf("couldn't reach %s", hostOf(rawURL))
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		// The code only: the reason text is the remote's own.
		return fmt.Errorf("%s answered HTTP %d", hostOf(rawURL), resp.StatusCode)
	}
	return nil
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return "the service"
}

func (s *Service) ntfy(ctx context.Context, c protocol.NotifyChannel, m message) error {
	prio, tag := 4, "warning"
	switch {
	case m.Event == KindMessage:
		prio, tag = map[string]int{protocol.PriorityLow: 2, protocol.PriorityNormal: 3, protocol.PriorityHigh: 4, protocol.PriorityCritical: 5}[m.Priority], "speech_balloon"
		if m.Group != "" {
			tag = m.Group
		}
	case m.Resolved:
		prio, tag = 3, "white_check_mark"
	case m.Critical:
		prio, tag = 5, "rotating_light"
	case m.Event == KindVaultRequest:
		tag = "key"
	}
	payload := map[string]any{"topic": c.Topic, "title": m.Title, "message": m.Body, "priority": prio, "tags": []string{tag}}
	if m.Markdown {
		payload["markdown"] = true
	}
	body, _ := json.Marshal(payload)
	h := http.Header{}
	if c.Token != "" {
		h.Set("Authorization", "Bearer "+c.Token)
	}
	server := strings.TrimRight(c.Server, "/")
	if server == "" {
		server = protocol.DefaultNtfyServer
	}
	return s.post(ctx, server+"/", "application/json", body, h)
}

func (s *Service) pushover(ctx context.Context, c protocol.NotifyChannel, m message) error {
	prio := "0"
	switch {
	case m.Event == KindMessage:
		prio = map[string]string{protocol.PriorityLow: "-1", protocol.PriorityNormal: "0", protocol.PriorityHigh: "1", protocol.PriorityCritical: "1"}[m.Priority]
	case m.Resolved:
		prio = "-1"
	case m.Critical:
		prio = "1"
	}
	form := url.Values{"token": {c.Token}, "user": {c.UserKey}, "title": {m.Title}, "message": {m.Body}, "priority": {prio},
		"timestamp": {strconv.FormatInt(m.At.Unix(), 10)}}
	return s.post(ctx, s.PushoverURL, "application/x-www-form-urlencoded", []byte(form.Encode()), nil)
}

func (s *Service) webhook(ctx context.Context, c protocol.NotifyChannel, m message) error {
	var body any
	switch c.Format {
	case protocol.WebhookSlack:
		body = map[string]any{"text": "*" + m.Title + "*\n" + m.Body}
	case protocol.WebhookTeams:
		// Teams Workflows ("When a Teams webhook request is received"): an Adaptive Card.
		color := "Warning"
		if m.Critical {
			color = "Attention"
		}
		if m.Resolved {
			color = "Good"
		}
		if m.Event == KindMessage && !m.Critical {
			color = "Default"
		}
		body = map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body": []any{
					map[string]any{"type": "TextBlock", "text": m.Title, "weight": "Bolder", "size": "Medium", "color": color, "wrap": true},
					map[string]any{"type": "TextBlock", "text": m.Body, "wrap": true},
				},
			},
		}}}
	default:
		body = map[string]any{"source": "paddock", "event": m.Event, "severity": m.Severity, "machine": m.Machine, "machineId": m.MachineID,
			"metric": m.Metric, "value": m.Value, "threshold": m.Threshold, "title": m.Title, "message": m.Body, "at": m.At.UTC()}
		if m.Event == KindMessage {
			body = map[string]any{"source": "paddock", "event": m.Event, "priority": m.Priority, "group": m.Group, "machine": m.Machine,
				"machineId": m.MachineID, "title": m.Title, "message": m.Body, "at": m.At.UTC()}
		}
	}
	b, _ := json.Marshal(body)
	return s.post(ctx, c.URL, "application/json", b, nil)
}

// emailMessage builds a plain-text mail; header values were validated (no line breaks).
func emailMessage(c protocol.NotifyChannel, m message, now time.Time) []byte {
	var b strings.Builder
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", c.From)
	h("To", strings.Join(c.To, ", "))
	// Machine names come from agents and admins: never let one start a new header.
	h("Subject", mime.QEncoding.Encode("utf-8", strings.Join(strings.Fields(m.Title), " ")))
	h("Date", now.UTC().Format(time.RFC1123Z))
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "8bit")
	h("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(m.Body, "\n", "\r\n"))
	b.WriteString("\r\n\r\n-- \r\nSent by Paddock. Change where alarms go in Paddock: Settings → your hub → Alarms.\r\n")
	return []byte(b.String())
}

// smtpSend: implicit TLS (465) or STARTTLS (587); never in the clear.
func (s *Service) smtpSend(c protocol.NotifyChannel, msg []byte) error {
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	tc := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	var cl *smtp.Client
	if c.TLS == protocol.SMTPTLS {
		conn, err := tls.DialWithDialer(s.dialer(), "tcp", addr, tc)
		if err != nil {
			return fmt.Errorf("couldn't connect to %s: %v", addr, err)
		}
		if cl, err = smtp.NewClient(conn, c.SMTPHost); err != nil {
			conn.Close()
			return err
		}
	} else {
		conn, err := s.dialer().Dial("tcp", addr)
		if err != nil {
			return fmt.Errorf("couldn't connect to %s: %v", addr, err)
		}
		if cl, err = smtp.NewClient(conn, c.SMTPHost); err != nil {
			conn.Close()
			return err
		}
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			cl.Close()
			return fmt.Errorf("%s doesn't offer STARTTLS; mail isn't sent unencrypted", addr)
		}
		if err := cl.StartTLS(tc); err != nil {
			cl.Close()
			return fmt.Errorf("STARTTLS with %s: %v", addr, err)
		}
	}
	defer cl.Close()
	_ = cl.Hello("paddock")
	if c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.SMTPHost)); err != nil {
			return fmt.Errorf("%s refused the sign-in: %v", c.SMTPHost, err)
		}
	}
	from, _ := mailAddr(c.From)
	if err := cl.Mail(from); err != nil {
		return err
	}
	for _, t := range c.To {
		to, _ := mailAddr(t)
		if err := cl.Rcpt(to); err != nil {
			return fmt.Errorf("%s refused %s: %v", c.SMTPHost, to, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func mailAddr(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil {
		return "", err
	}
	return a.Address, nil
}
