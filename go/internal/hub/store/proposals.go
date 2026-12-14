package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Proposal is a command an MCP client proposed (SPEC §20).
type Proposal = protocol.Proposal

// ProposalDecision moves a pending proposal to approved or rejected.
type ProposalDecision struct {
	Status  string // approved or rejected
	At      time.Time
	By      string
	BatchID string // approved
	Note    string // rejected (optional)
}

// ErrNotPending: the proposal was already decided or expired.
var ErrNotPending = errors.New("proposal is no longer pending")

const proposalCols = `id, token_id, token_name, machine_ids, kind, args, run_as, timeout_sec, reason, status, created_at, expires_at, decided_at, decided_by, batch_id, note`

func (s *SQLite) CreateProposal(ctx context.Context, p Proposal) error {
	args := p.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO mcp_proposals(id, token_id, token_name, machine_ids, kind, args, run_as, timeout_sec, reason, status, created_at, expires_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.TokenID, p.TokenName, strings.Join(p.MachineIDs, ","), p.Kind, string(args), p.RunAs, p.TimeoutSec, p.Reason, p.Status, ms(p.CreatedAt), ms(p.ExpiresAt))
	return err
}

func scanProposal(sc interface{ Scan(...any) error }) (Proposal, error) {
	var p Proposal
	var machines, args string
	var created, expires int64
	var decidedAt sql.NullInt64
	var decidedBy, batch, note sql.NullString
	if err := sc.Scan(&p.ID, &p.TokenID, &p.TokenName, &machines, &p.Kind, &args, &p.RunAs, &p.TimeoutSec, &p.Reason, &p.Status,
		&created, &expires, &decidedAt, &decidedBy, &batch, &note); err != nil {
		return p, err
	}
	p.MachineIDs = strings.Split(machines, ",")
	p.Args = json.RawMessage(args)
	p.CreatedAt = time.UnixMilli(created).UTC()
	p.ExpiresAt = time.UnixMilli(expires).UTC()
	if decidedAt.Valid {
		t := time.UnixMilli(decidedAt.Int64).UTC()
		p.DecidedAt = &t
	}
	if decidedBy.Valid {
		p.DecidedBy = &decidedBy.String
	}
	if batch.Valid {
		p.BatchID = &batch.String
	}
	if note.Valid {
		p.Note = &note.String
	}
	return p, nil
}

func (s *SQLite) GetProposal(ctx context.Context, id string) (Proposal, error) {
	p, err := scanProposal(s.db.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM mcp_proposals WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

// ListProposals returns proposals newest first; status "" means all.
func (s *SQLite) ListProposals(ctx context.Context, status string, limit int) ([]Proposal, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + proposalCols + ` FROM mcp_proposals`
	var args []any
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Proposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLite) CountPendingProposals(ctx context.Context, tokenID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_proposals WHERE token_id = ? AND status = ?`, tokenID, protocol.ProposalPending).Scan(&n)
	return n, err
}

// DecideProposal approves or rejects a pending proposal, once.
func (s *SQLite) DecideProposal(ctx context.Context, id string, d ProposalDecision) (Proposal, error) {
	var batch, note any
	if d.BatchID != "" {
		batch = d.BatchID
	}
	if d.Note != "" {
		note = d.Note
	}
	res, err := s.db.ExecContext(ctx, `UPDATE mcp_proposals SET status = ?, decided_at = ?, decided_by = ?, batch_id = ?, note = ?
		WHERE id = ? AND status = ?`, d.Status, ms(d.At), d.By, batch, note, id, protocol.ProposalPending)
	if err != nil {
		return Proposal{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.GetProposal(ctx, id); err != nil {
			return Proposal{}, err
		}
		return Proposal{}, ErrNotPending
	}
	return s.GetProposal(ctx, id)
}

// ExpireProposals marks pending proposals past their expiry and returns them.
func (s *SQLite) ExpireProposals(ctx context.Context, now time.Time) ([]Proposal, error) {
	rows, err := s.db.QueryContext(ctx, `UPDATE mcp_proposals SET status = ?, decided_at = ? WHERE status = ? AND expires_at <= ? RETURNING `+proposalCols,
		protocol.ProposalExpired, ms(now), protocol.ProposalPending, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Proposal
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
