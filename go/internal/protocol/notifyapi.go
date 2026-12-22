package protocol

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Notification API: scripts and cron jobs send alerts through the hub's
// notification channels (ntfy, Pushover, webhook, email) with
// POST /api/v1/notify and a notify-only token (nt_…). The token can do
// nothing else: it reads nothing and cannot reach the admin API or MCP.
// Tokens live with the MCP tokens (scope "notify"), salted and hashed.

// ScopeNotify is the only scope a notification token holds.
const ScopeNotify = "notify"

// Priorities, lowest first. "critical" also reaches channels set to
// critical alarms only.
const (
	PriorityLow      = "low"
	PriorityNormal   = "normal"
	PriorityHigh     = "high"
	PriorityCritical = "critical"
)

// NotifyPriorities are every priority a message may have.
var NotifyPriorities = []string{PriorityLow, PriorityNormal, PriorityHigh, PriorityCritical}

// Limits for POST /api/v1/notify.
const (
	MaxNotifyTitle   = 200
	MaxNotifyMessage = 4000
	MaxNotifyGroup   = 64
	// MaxNotifyTokenDays: notification tokens live in scripts, so they may
	// last longer than MCP tokens.
	MaxNotifyTokenDays = 3650
)

// TypeNotificationPosted is the hub -> admin event for a message sent
// through POST /api/v1/notify (the apps show it in Activity).
const TypeNotificationPosted = "notification.posted"

var notifyGroupRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// NotifyRequest is the body of POST /api/v1/notify.
type NotifyRequest struct {
	Title string `json:"title"`
	// Message: plain text or Markdown (rendered where the channel supports it).
	Message   string `json:"message"`
	Priority  string `json:"priority,omitempty"` // default normal
	MachineID string `json:"machineId,omitempty"`
	Group     string `json:"group,omitempty"` // e.g. "backups": a tag on ntfy, a prefix elsewhere
}

// Normalized trims fields and fills the default priority.
func (r NotifyRequest) Normalized() NotifyRequest {
	r.Title = strings.TrimSpace(r.Title)
	r.Message = strings.TrimSpace(r.Message)
	r.MachineID = strings.TrimSpace(r.MachineID)
	r.Group = strings.TrimSpace(r.Group)
	if r.Priority == "" {
		r.Priority = PriorityNormal
	}
	return r
}

// Validate checks a normalized request.
func (r NotifyRequest) Validate() error {
	if r.Title == "" || utf8.RuneCountInString(r.Title) > MaxNotifyTitle {
		return fmt.Errorf("title: 1 to %d characters", MaxNotifyTitle)
	}
	if strings.ContainsAny(r.Title, "\r\n") {
		return fmt.Errorf("title: one line")
	}
	if r.Message == "" || utf8.RuneCountInString(r.Message) > MaxNotifyMessage {
		return fmt.Errorf("message: 1 to %d characters", MaxNotifyMessage)
	}
	if !slices.Contains(NotifyPriorities, r.Priority) {
		return fmt.Errorf("priority: one of %s", strings.Join(NotifyPriorities, ", "))
	}
	if r.Group != "" && (len(r.Group) > MaxNotifyGroup || !notifyGroupRe.MatchString(r.Group)) {
		return fmt.Errorf("group: up to %d letters, digits, '.', '_' or '-'", MaxNotifyGroup)
	}
	if len(r.MachineID) > 128 {
		return fmt.Errorf("machineId: too long")
	}
	return nil
}

// NotifyResponse answers POST /api/v1/notify.
type NotifyResponse struct {
	ID string `json:"id"`
	// Channels the message was queued for (0: the hub has no enabled channel
	// for it; it still shows in the apps' Activity).
	Channels int       `json:"channels"`
	At       time.Time `json:"at"`
}

// Notification is a message sent through the API, as the apps list it
// (GET /api/v1/notifications) and as the notification.posted event.
type Notification struct {
	ID          string    `json:"id"`
	At          time.Time `json:"at"`
	Title       string    `json:"title"`
	Message     string    `json:"message"`
	Priority    string    `json:"priority"`
	MachineID   string    `json:"machineId,omitempty"`
	MachineName string    `json:"machineName,omitempty"`
	Group       string    `json:"group,omitempty"`
	// Who sent it: the token's id and name (an admin's test says so).
	TokenID   string `json:"tokenId,omitempty"`
	TokenName string `json:"tokenName"`
}

// NotifyTokenRequest is POST /api/v1/notify-tokens. The response is an
// MCPTokenCreated whose info has scopes ["notify"].
type NotifyTokenRequest struct {
	Name          string `json:"name"`
	ExpiresInDays int    `json:"expiresInDays"`
}

func (r NotifyTokenRequest) Validate() error {
	name := strings.TrimSpace(r.Name)
	if name == "" || len(name) > 64 {
		return fmt.Errorf("name: 1 to 64 characters")
	}
	if r.ExpiresInDays < 1 || r.ExpiresInDays > MaxNotifyTokenDays {
		return fmt.Errorf("expiresInDays: 1 to %d", MaxNotifyTokenDays)
	}
	return nil
}
