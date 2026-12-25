package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// MCPToken is a stored MCP token (SPEC §20): only the salted hash of its secret.
type MCPToken struct {
	TokenRecord
	Name   string
	Scopes []string
	// Redact: what the LLM sees only as pseudonyms. Stored with the scopes as
	// "redact:<what>" entries, so tokens need no extra column.
	Redact []string
	// Creator: the admin key that made it (SPEC §34.4), whose access caps
	// what it sees; "" for tokens made before access or with the static
	// token. Stored with the scopes too, as a "creator:<keyId>" entry.
	Creator    string
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

func (s *SQLite) CreateMCPToken(ctx context.Context, t MCPToken) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mcp_tokens(id, name, salt, hash, scopes, created_at, expires_at) VALUES (?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Salt, t.Hash, strings.Join(joinScopes(t.Scopes, t.Redact, t.Creator), ","), ms(t.CreatedAt), ms(t.ExpiresAt))
	return err
}

const redactPrefix, creatorPrefix = "redact:", "creator:"

func joinScopes(scopes, redact []string, creator string) []string {
	out := append([]string{}, scopes...)
	for _, r := range redact {
		out = append(out, redactPrefix+r)
	}
	if creator != "" {
		out = append(out, creatorPrefix+creator)
	}
	return out
}

const mcpCols = `id, name, salt, hash, scopes, created_at, expires_at, last_used_at, revoked_at`

func scanMCPToken(sc interface{ Scan(...any) error }) (MCPToken, error) {
	var t MCPToken
	var scopes string
	var created, expires int64
	var used, revoked sql.NullInt64
	if err := sc.Scan(&t.ID, &t.Name, &t.Salt, &t.Hash, &scopes, &created, &expires, &used, &revoked); err != nil {
		return t, err
	}
	if scopes != "" {
		for _, x := range strings.Split(scopes, ",") {
			if r, ok := strings.CutPrefix(x, redactPrefix); ok {
				t.Redact = append(t.Redact, r)
			} else if c, ok := strings.CutPrefix(x, creatorPrefix); ok {
				t.Creator = c
			} else {
				t.Scopes = append(t.Scopes, x)
			}
		}
	}
	t.CreatedAt = time.UnixMilli(created).UTC()
	t.ExpiresAt = time.UnixMilli(expires).UTC()
	if used.Valid {
		u := time.UnixMilli(used.Int64).UTC()
		t.LastUsedAt = &u
	}
	if revoked.Valid {
		r := time.UnixMilli(revoked.Int64).UTC()
		t.RevokedAt = &r
	}
	return t, nil
}

func (s *SQLite) GetMCPToken(ctx context.Context, id string) (MCPToken, error) {
	t, err := scanMCPToken(s.db.QueryRowContext(ctx, `SELECT `+mcpCols+` FROM mcp_tokens WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *SQLite) ListMCPTokens(ctx context.Context) ([]MCPToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+mcpCols+` FROM mcp_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MCPToken
	for rows.Next() {
		t, err := scanMCPToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLite) RevokeMCPToken(ctx context.Context, id string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, ms(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchMCPToken records use, at most once a minute per token (cheap writes).
func (s *SQLite) TouchMCPToken(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mcp_tokens SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)`,
		ms(now), id, ms(now.Add(-time.Minute)))
	return err
}
