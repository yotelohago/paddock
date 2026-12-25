package store

import (
	"context"
	"database/sql"
	"encoding/json"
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

// KeyRights: a key's role and access in a signed key set (SPEC §34.2,
// §34.4), its access with groups resolved to agent ids (nil: the role's
// preset; protocol.KeyAccess.Resolved).
type KeyRights struct {
	Role   string
	Access []protocol.AccessGrant
}

// ApplyKeySet stores signed set `version`, makes exactly the keys in roles
// the approved ones (others are revoked, and with them their tokens) and
// gives each its role and access and its tokens the scopes they give
// (SPEC §34.2, §34.4).
func (s *SQLite) ApplyKeySet(ctx context.Context, version int, sg protocol.Signed, roles map[string]KeyRights, now time.Time) error {
	keep := make([]string, 0, len(roles))
	for k := range roles {
		keep = append(keep, k)
	}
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
	if err := revokeTokensOfRevokedKeysTx(ctx, tx, now); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE admin_keys SET approved = 1, revoked_at = NULL WHERE key_id IN (`+ph+`)`, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); int(n) != len(keep) {
		return ErrConflict // a key in the set isn't paired with this hub
	}
	// Removed Macs: revoking the key also ends its admin tokens.
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET approved = 0, revoked_at = ? WHERE approved = 1 AND key_id NOT IN (`+ph+`)`,
		append([]any{ms(now)}, args...)...); err != nil {
		return err
	}
	if err := revokeTokensOfRevokedKeysTx(ctx, tx, now); err != nil {
		return err
	}
	// A signed set ends a recovery reset (see ResetAdminKeys).
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET reset_at = NULL WHERE reset_at IS NOT NULL`); err != nil {
		return err
	}
	if err := setRolesTx(ctx, tx, roles); err != nil {
		return err
	}
	return tx.Commit()
}

// revokeTokensOfRevokedKeysTx ends, for good, every admin token of a key that
// is revoked now. A token is otherwise rejected only through its key's
// revoked_at, which pairing again (or a recovery reset) clears: the old
// tokens must not come back with the key (and get its scopes again).
func revokeTokensOfRevokedKeysTx(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE admin_tokens SET revoked_at = ? WHERE revoked_at IS NULL
		AND key_id IN (SELECT key_id FROM admin_keys WHERE revoked_at IS NOT NULL)`, ms(now))
	return err
}

// setRolesTx gives each key in roles its role and access and its tokens the
// scopes they give; every other key loses its role and access and its
// tokens every scope.
func setRolesTx(ctx context.Context, tx *sql.Tx, roles map[string]KeyRights) error {
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET role = NULL, access = NULL`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admin_tokens SET scopes = ''`); err != nil {
		return err
	}
	for k, r := range roles {
		role := protocol.EffectiveRole(r.Role)
		var access any // NULL: the role's preset
		if r.Access != nil {
			b, err := json.Marshal(r.Access)
			if err != nil {
				return err
			}
			access = string(b)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET role = ?, access = ? WHERE key_id = ? AND approved = 1`, role, access, k); err != nil {
			return err
		}
		scopes := protocol.KeyAccess{Role: role, Access: r.Access}.HubScopes()
		if _, err := tx.ExecContext(ctx, `UPDATE admin_tokens SET scopes = ? WHERE key_id = ? AND revoked_at IS NULL`,
			protocol.JoinScopes(scopes), k); err != nil {
			return err
		}
	}
	return nil
}

// SyncRoles sets the approved keys' roles, access and their tokens' scopes
// again (at start, from the latest signed key set, or every approved key as
// owner when there is none), so the stored scopes always follow the signed
// set and this version's role and permission tables.
func (s *SQLite) SyncRoles(ctx context.Context, roles map[string]KeyRights) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := setRolesTx(ctx, tx, roles); err != nil {
		return err
	}
	return tx.Commit()
}

// ListKeySets returns every signed key set with a version above after, oldest first.
func (s *SQLite) ListKeySets(ctx context.Context, after int) ([]protocol.Signed, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT payload, key_id, signature FROM admin_keysets WHERE version > ? ORDER BY version`, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []protocol.Signed{}
	for rows.Next() {
		var sg protocol.Signed
		if err := rows.Scan(&sg.Payload, &sg.KeyID, &sg.Signature); err != nil {
			return nil, err
		}
		out = append(out, sg)
	}
	return out, rows.Err()
}

func (s *SQLite) DeclineAdminKey(ctx context.Context, keyID string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE admin_keys SET revoked_at = ? WHERE key_id = ? AND approved = 0 AND revoked_at IS NULL`, ms(now), keyID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := revokeTokensOfRevokedKeysTx(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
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
	if err := revokeTokensOfRevokedKeysTx(ctx, tx, now); err != nil { // a kept key removed before keeps its old tokens revoked
		return err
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
	if err := revokeTokensOfRevokedKeysTx(ctx, tx, now); err != nil {
		return err
	}
	// The hub's owner recovers it: the kept keys are owners of the hub's
	// own data, and until the next signed set the hub checks key sets
	// against them (reset_at) rather than the last signed set, which may
	// not contain any of them. Agents still decide for themselves (trust
	// reset).
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET reset_at = NULL`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET reset_at = ? WHERE key_id IN (`+ph+`)`, append([]any{ms(now)}, args...)...); err != nil {
		return err
	}
	roles := map[string]KeyRights{}
	for _, k := range keep {
		roles[k] = KeyRights{Role: protocol.RoleOwner}
	}
	if err := setRolesTx(ctx, tx, roles); err != nil {
		return err
	}
	return tx.Commit()
}
