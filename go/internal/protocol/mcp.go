package protocol

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// LLM access via MCP (SPEC §20): dedicated mt_ tokens with scopes. All are
// read-only except commands:propose, which only creates proposals that an
// admin reviews and signs in the app.

const (
	ScopeMachinesRead  = "machines:read"
	ScopeInventoryRead = "inventory:read"
	ScopeHistoryRead   = "history:read"
	ScopeCommandsRead  = "commands:read"
	ScopeAuditRead     = "audit:read"
	// ScopeCommandsPropose lets a client propose commands; nothing runs
	// until an admin signs it.
	ScopeCommandsPropose = "commands:propose"
)

// What a token can hide from the LLM: each value becomes a stable
// pseudonym (host-…, ip-…, user-…), different for every token.
const (
	RedactHostnames = "hostnames"
	RedactIPs       = "ips"
	RedactUsernames = "usernames"
)

// MCPRedactions are every redaction a token may ask for.
var MCPRedactions = []string{RedactHostnames, RedactIPs, RedactUsernames}

// MCPScopes are every scope a token may hold.
var MCPScopes = []string{ScopeMachinesRead, ScopeInventoryRead, ScopeHistoryRead, ScopeCommandsRead, ScopeAuditRead, ScopeCommandsPropose}

// MCPToken is a token's description (never the token itself).
type MCPToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
	// Redact: what the LLM sees only as pseudonyms (MCPRedactions).
	Redact []string `json:"redact,omitempty"`
}

// MCPTokenRequest is POST /api/v1/mcp-tokens.
type MCPTokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays int      `json:"expiresInDays"`
	Redact        []string `json:"redact,omitempty"`
}

// MaxMCPTokenDays bounds a token's life.
const MaxMCPTokenDays = 365

func (r MCPTokenRequest) Validate() error {
	name := strings.TrimSpace(r.Name)
	if name == "" || len(name) > 64 {
		return fmt.Errorf("name: 1 to 64 characters")
	}
	if len(r.Scopes) == 0 {
		return fmt.Errorf("choose at least one scope")
	}
	for _, s := range r.Scopes {
		if !slices.Contains(MCPScopes, s) {
			return fmt.Errorf("unknown scope %q", s)
		}
	}
	for _, x := range r.Redact {
		if !slices.Contains(MCPRedactions, x) {
			return fmt.Errorf("unknown redaction %q", x)
		}
	}
	if r.ExpiresInDays < 1 || r.ExpiresInDays > MaxMCPTokenDays {
		return fmt.Errorf("expiresInDays: 1 to %d", MaxMCPTokenDays)
	}
	return nil
}

// MCPTokenCreated is the create response: the token is shown only here.
type MCPTokenCreated struct {
	Token string   `json:"token"`
	Info  MCPToken `json:"info"`
}

// ProposalKinds are the command kinds an MCP client may propose. Never
// installSSHKey, setConfig, resetConfig or limaCtl: those change who can get
// in or how the agent behaves.
var ProposalKinds = []string{KindShell, KindRefreshInventory, KindCheckUpdates, KindInstallUpdates, KindReboot, KindShutdown, KindLockScreen}

// Proposal statuses.
const (
	ProposalPending  = "pending"
	ProposalApproved = "approved"
	ProposalRejected = "rejected"
	ProposalExpired  = "expired"
)

// TypeProposalChanged is the hub -> admin event when a proposal is created,
// approved, rejected or expires.
const TypeProposalChanged = "proposal.changed"

// Proposal is a command an MCP client proposed (SPEC §20). Reason was
// written by the LLM: show it as untrusted text.
type Proposal struct {
	ID         string          `json:"id"`
	TokenID    string          `json:"tokenId"`
	TokenName  string          `json:"tokenName"`
	MachineIDs []string        `json:"machineIds"`
	Kind       string          `json:"kind"`
	Args       json.RawMessage `json:"args"`
	RunAs      string          `json:"runAs"`
	TimeoutSec int             `json:"timeoutSec"`
	Reason     string          `json:"reason"`
	Status     string          `json:"status"`
	CreatedAt  time.Time       `json:"createdAt"`
	ExpiresAt  time.Time       `json:"expiresAt"`
	DecidedAt  *time.Time      `json:"decidedAt,omitempty"`
	DecidedBy  *string         `json:"decidedBy,omitempty"`
	BatchID    *string         `json:"batchId,omitempty"`
	Note       *string         `json:"note,omitempty"`
}

// ProposalRejection is POST /api/v1/proposals/{id}/reject.
type ProposalRejection struct {
	Note string `json:"note,omitempty"`
}
