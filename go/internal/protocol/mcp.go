package protocol

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// LLM access via MCP (SPEC §20): dedicated mt_ tokens with read-only scopes.

const (
	ScopeMachinesRead  = "machines:read"
	ScopeInventoryRead = "inventory:read"
	ScopeHistoryRead   = "history:read"
	ScopeCommandsRead  = "commands:read"
	ScopeAuditRead     = "audit:read"
)

// MCPScopes are every scope a token may hold.
var MCPScopes = []string{ScopeMachinesRead, ScopeInventoryRead, ScopeHistoryRead, ScopeCommandsRead, ScopeAuditRead}

// MCPToken is a token's description (never the token itself).
type MCPToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	RevokedAt  *time.Time `json:"revokedAt,omitempty"`
}

// MCPTokenRequest is POST /api/v1/mcp-tokens.
type MCPTokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays int      `json:"expiresInDays"`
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
