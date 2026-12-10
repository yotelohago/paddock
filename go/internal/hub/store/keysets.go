package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func (s *SQLite) CurrentKeySet(ctx context.Context) (int, *protocol.Signed, error) {
	var v int
	var sg protocol.Signed
	err := s.db.QueryRowContext(ctx, `SELECT version, payload, key_id, signature FROM admin_keysets ORDER BY version DESC LIMIT 1`).
		Scan(&v, &sg.Payload, &sg.KeyID, &sg.Signature)
	if err == sql.ErrNoRows {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	return v, &sg, nil
}

func (s *SQLite) ApplyKeySet(ctx context.Context, version int, sg protocol.Signed, keep []string, now time.Time) error {
	if len(keep) == 0 {
		return ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cur int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM admin_keysets`).Scan(&cur); err != nil {
		return err
	}
	if version != cur+1 {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_keysets(version, payload, key_id, signature, created_at) VALUES (?,?,?,?,?)`,
		version, sg.Payload, sg.KeyID, sg.Signature, ms(now)); err != nil {
		return err
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(keep)), ",")
	args := make([]any, len(keep))
	for i, k := range keep {
		args[i] = k
	}
	res, err := tx.ExecContext(ctx, `UPDATE admin_keys SET approved = 1, revoked_at = NULL WHERE key_id IN (`+ph+`)`, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); int(n) != len(keep) {
		return ErrConflict // a key in the set isn't paired with this hub
	}
	// Removed Macs: revoking the key also rejects its admin tokens.
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET approved = 0, revoked_at = ? WHERE approved = 1 AND key_id NOT IN (`+ph+`)`,
		append([]any{ms(now)}, args...)...); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) DeclineAdminKey(ctx context.Context, keyID string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE admin_keys SET revoked_at = ? WHERE key_id = ? AND approved = 0 AND revoked_at IS NULL`, ms(now), keyID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ResetAdminKeys is the recovery path when no approved admin Mac is left
// (lost, replaced, or its key became unusable). It runs from the hub's own
// machine (`paddock hub admins reset`), whose owner already controls the hub:
// the given paired keys become the only approved ones; all others are revoked
// (and with them their admin tokens). Agents still need `paddock agent trust
// reset` on each machine: the hub can't make them trust a key.
func (s *SQLite) ResetAdminKeys(ctx context.Context, keep []string, now time.Time) error {
	if len(keep) == 0 {
		return ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ph := strings.TrimSuffix(strings.Repeat("?,", len(keep)), ",")
	args := make([]any, len(keep))
	for i, k := range keep {
		args[i] = k
	}
	res, err := tx.ExecContext(ctx, `UPDATE admin_keys SET approved = 1, revoked_at = NULL WHERE key_id IN (`+ph+`)`, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); int(n) != len(keep) {
		return ErrNotFound // a key isn't paired with this hub
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET approved = 0, revoked_at = ? WHERE key_id NOT IN (`+ph+`) AND (approved = 1 OR revoked_at IS NULL)`,
		append([]any{ms(now)}, args...)...); err != nil {
		return err
	}
	return tx.Commit()
}
