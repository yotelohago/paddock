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

// ---- admin keys, tokens, pairing ----

type AdminKey struct {
	KeyID      string
	PublicKey  string
	DeviceName string
	Approved   bool
	CreatedAt  time.Time
	RevokedAt  *time.Time
	// Role in the latest accepted signed key set (SPEC §34.2); "" when the
	// key isn't in it (pending or removed).
	Role string
	// Access: its access in that set when customised (SPEC §34.4), with
	// groups resolved to agent ids; nil for the role's preset.
	Access []protocol.AccessGrant
	// RoleHint: the role its pairing code was made for ("" none). Kept
	// while pending, for the approver; never a grant.
	RoleHint string
	// ResetAt: kept by `paddock hub admins reset` and not yet in a signed
	// key set (nil otherwise). While any approved key has it, the hub checks
	// key sets against the approved keys rather than the last signed set.
	ResetAt *time.Time
}

type AdminToken struct {
	TokenRecord
	KeyID     string
	RevokedAt *time.Time
	// Scopes: what the hub serves this token, derived from its key's role
	// and access.
	Scopes []string
	// Approved: its key is approved (false: pending approval).
	Approved bool
	// Role and Access of its key (AdminKey): which machines each scope
	// reaches (protocol.KeyAccess.ScopeMachines).
	Role   string
	Access []protocol.AccessGrant
}

type PairParams struct {
	// Proven: the request proved it holds the key (a signature over the
	// pairing code). Needed to pair a key that is already paired again.
	Proven     bool
	Now        time.Time
	VerifyCode func(TokenRecord) bool
	Key        AdminKey
	Token      TokenRecord
}

var ErrDuplicate = errors.New("already exists")

// CreatePairingCode stores a pairing code's hash, with an optional role hint
// ("" none) that the device pairing with it keeps while it waits.
// LivePairingCodes returns the ids of unused, unexpired pairing codes.
func (s *SQLite) LivePairingCodes(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM pairing_codes WHERE used_at IS NULL AND expires_at > ?`, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ExpirePairingCode ends a pairing code now.
func (s *SQLite) ExpirePairingCode(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE pairing_codes SET expires_at = ? WHERE id = ? AND expires_at > ?`, ms(now), id, ms(now))
	return err
}

func (s *SQLite) CreatePairingCode(ctx context.Context, rec TokenRecord, expires time.Time, roleHint string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO pairing_codes(id, salt, hash, expires_at, created_at, role) VALUES (?,?,?,?,?,?)`,
		rec.ID, rec.Salt, rec.Hash, ms(expires), ms(rec.CreatedAt), nullStr(roleHint))
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Pair consumes a matching pairing code and stores the admin key and token in one
// transaction. The first key ever paired is approved; later ones need approval.
// It also returns the role hint the device keeps while it waits (its code's;
// "" for none, or when approved).
func (s *SQLite) Pair(ctx context.Context, p PairParams) (approved bool, roleHint string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, salt, hash, COALESCE(role, '') FROM pairing_codes WHERE used_at IS NULL AND expires_at > ?`, ms(p.Now))
	if err != nil {
		return false, "", err
	}
	var match, hint string
	for rows.Next() {
		var r TokenRecord
		var role string
		if err := rows.Scan(&r.ID, &r.Salt, &r.Hash, &role); err != nil {
			rows.Close()
			return false, "", err
		}
		if match == "" && p.VerifyCode(r) {
			match, hint = r.ID, role
		}
	}
	rows.Close()
	if match == "" {
		return false, "", ErrTokenInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pairing_codes SET used_at = ? WHERE id = ?`, ms(p.Now), match); err != nil {
		return false, "", err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_keys WHERE approved = 1 AND revoked_at IS NULL`).Scan(&n); err != nil {
		return false, "", err
	}
	approved = n == 0
	var exists int
	tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_keys WHERE key_id = ?`, p.Key.KeyID).Scan(&exists)
	if exists > 0 && !p.Proven {
		// Anyone with a pairing code knows every admin's public key: without
		// proof, pairing it again would hand them a token for that key id
		// (and its scopes, and clear its removal). Nothing changes.
		return false, "", ErrKeyPaired
	}
	if exists > 0 {
		// Re-pairing the same device (proven) keeps its approval state; it just gets a new token.
		var a int
		tx.QueryRowContext(ctx, `SELECT approved FROM admin_keys WHERE key_id = ?`, p.Key.KeyID).Scan(&a)
		approved = a == 1
		// A removed or declined device pairing again starts over: its old
		// tokens stay revoked (only the new one works).
		if err := revokeTokensOfRevokedKeysTx(ctx, tx, p.Now); err != nil {
			return false, "", err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET device_name = ?, revoked_at = NULL WHERE key_id = ?`, p.Key.DeviceName, p.Key.KeyID); err != nil {
			return false, "", err
		}
		if !approved {
			// A pending device pairing again takes the new code's hint.
			if _, err := tx.ExecContext(ctx, `UPDATE admin_keys SET role_hint = ? WHERE key_id = ?`, nullStr(hint), p.Key.KeyID); err != nil {
				return false, "", err
			}
		}
	} else {
		// The first key ever is approved without a signed set: an owner.
		var role, roleHint any
		if approved {
			role = protocol.RoleOwner
		} else {
			roleHint = nullStr(hint)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO admin_keys(key_id, public_key, device_name, approved, created_at, role, role_hint) VALUES (?,?,?,?,?,?,?)`,
			p.Key.KeyID, p.Key.PublicKey, p.Key.DeviceName, approved, ms(p.Now), role, roleHint); err != nil {
			return false, "", err
		}
	}
	// The token's scopes come from the key's role (none while pending).
	var role sql.NullString
	tx.QueryRowContext(ctx, `SELECT role FROM admin_keys WHERE key_id = ? AND approved = 1`, p.Key.KeyID).Scan(&role)
	scopes := ""
	if role.Valid {
		scopes = protocol.JoinScopes(protocol.RightsOf(role.String).HubScopes)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_tokens(id, key_id, salt, hash, created_at, scopes) VALUES (?,?,?,?,?,?)`,
		p.Token.ID, p.Key.KeyID, p.Token.Salt, p.Token.Hash, ms(p.Now), scopes); err != nil {
		return false, "", err
	}
	if approved {
		hint = ""
	}
	return approved, hint, tx.Commit()
}

func (s *SQLite) ListAdminKeys(ctx context.Context) ([]AdminKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key_id, public_key, device_name, approved, created_at, revoked_at, COALESCE(role, ''), COALESCE(role_hint, ''), reset_at, access FROM admin_keys ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminKey
	for rows.Next() {
		var k AdminKey
		var created int64
		var access sql.NullString
		if err := rows.Scan(&k.KeyID, &k.PublicKey, &k.DeviceName, &k.Approved, &created, nt{&k.RevokedAt}, &k.Role, &k.RoleHint, nt{&k.ResetAt}, &access); err != nil {
			return nil, err
		}
		k.CreatedAt = time.UnixMilli(created).UTC()
		k.Access = decodeAccess(access)
		out = append(out, k)
	}
	return out, rows.Err()
}

// RetireOlderAdminTokens ends every other admin token of token id's key that
// was issued before it, and returns how many it ended. A device that pairs
// again keeps one working token (SPEC §4.1), but only from the moment it
// uses the new one: until then the old one keeps working, so a pairing the
// app refuses or the person never confirms (Pair Again's key change) leaves
// the device as it was. "Before" must hold by issue time and by insertion
// order alike, so a hub clock that went back can't let an old token end a
// newer one.
func (s *SQLite) RetireOlderAdminTokens(ctx context.Context, id string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE admin_tokens SET revoked_at = ? WHERE revoked_at IS NULL AND id <> ?
		AND key_id = (SELECT key_id FROM admin_tokens WHERE id = ?)
		AND created_at <= (SELECT created_at FROM admin_tokens WHERE id = ?)
		AND rowid < (SELECT rowid FROM admin_tokens WHERE id = ?)`, ms(now), id, id, id, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLite) GetAdminToken(ctx context.Context, id string) (AdminToken, error) {
	var t AdminToken
	var created int64
	var scopes string
	var access sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT t.id, t.key_id, t.salt, t.hash, t.created_at, COALESCE(t.revoked_at, k.revoked_at), t.scopes, k.approved,
		COALESCE(k.role, ''), k.access
		FROM admin_tokens t JOIN admin_keys k ON k.key_id = t.key_id WHERE t.id = ?`, id).
		Scan(&t.ID, &t.KeyID, &t.Salt, &t.Hash, &created, nt{&t.RevokedAt}, &scopes, &t.Approved, &t.Role, &access)
	t.Scopes = protocol.ParseScopes(scopes)
	t.Access = decodeAccess(access)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.CreatedAt = time.UnixMilli(created).UTC()
	return t, err
}

// ---- batches and commands ----

type Batch struct {
	BatchID        string
	Payload        string // base64, exactly as signed
	KeyID          string
	Signature      string
	Kind           string
	Actor          string
	QueueIfOffline bool
	CreatedAt      time.Time
	ExpiresAt      time.Time
}

type Command struct {
	ID              string
	BatchID         string
	MachineID       string
	Kind            string
	Args            json.RawMessage
	RunAs           string
	TimeoutSec      int
	Status          string
	ExitCode        *int64
	Error           *string
	Actor           string // from the batch
	CreatedAt       time.Time
	QueuedUntil     *time.Time
	AcceptedAt      *time.Time
	FinishedAt      *time.Time
	DurationMs      *int64
	StdoutTruncated bool
	StderrTruncated bool
}

func (s *SQLite) CreateBatch(ctx context.Context, b Batch, cmds []Command) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO command_batches(batch_id, payload, key_id, signature, kind, actor, queue_if_offline, created_at, expires_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, b.BatchID, b.Payload, b.KeyID, b.Signature, b.Kind, b.Actor, b.QueueIfOffline, ms(b.CreatedAt), ms(b.ExpiresAt)); err != nil {
		if isConstraint(err) {
			return ErrDuplicate
		}
		return err
	}
	for _, c := range cmds {
		if _, err := tx.ExecContext(ctx, `INSERT INTO commands(id, batch_id, machine_id, kind, args, run_as, timeout_sec, status, error, created_at, queued_until)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, c.ID, c.BatchID, c.MachineID, c.Kind, string(c.Args), c.RunAs, c.TimeoutSec, c.Status, c.Error, ms(c.CreatedAt), ntv(c.QueuedUntil)); err != nil {
			if isConstraint(err) {
				return ErrDuplicate
			}
			return err
		}
	}
	return tx.Commit()
}

func isConstraint(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint")
}

func (s *SQLite) GetBatch(ctx context.Context, id string) (Batch, error) {
	var b Batch
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT batch_id, payload, key_id, signature, kind, actor, queue_if_offline, created_at, expires_at FROM command_batches WHERE batch_id = ?`, id).
		Scan(&b.BatchID, &b.Payload, &b.KeyID, &b.Signature, &b.Kind, &b.Actor, &b.QueueIfOffline, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	b.CreatedAt, b.ExpiresAt = time.UnixMilli(created).UTC(), time.UnixMilli(expires).UTC()
	return b, err
}

const commandCols = `c.id, c.batch_id, c.machine_id, c.kind, c.args, c.run_as, c.timeout_sec, c.status, c.exit_code, c.error, b.actor,
	c.created_at, c.queued_until, c.accepted_at, c.finished_at, c.duration_ms, c.stdout_truncated, c.stderr_truncated`

func scanCommand(r scanner) (Command, error) {
	var c Command
	var args string
	var created int64
	err := r.Scan(&c.ID, &c.BatchID, &c.MachineID, &c.Kind, &args, &c.RunAs, &c.TimeoutSec, &c.Status, &c.ExitCode, &c.Error, &c.Actor,
		&created, nt{&c.QueuedUntil}, nt{&c.AcceptedAt}, nt{&c.FinishedAt}, &c.DurationMs, &c.StdoutTruncated, &c.StderrTruncated)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	c.Args, c.CreatedAt = json.RawMessage(args), time.UnixMilli(created).UTC()
	return c, err
}

func (s *SQLite) GetCommand(ctx context.Context, id string) (Command, error) {
	return scanCommand(s.db.QueryRowContext(ctx, `SELECT `+commandCols+` FROM commands c JOIN command_batches b ON b.batch_id = c.batch_id WHERE c.id = ?`, id))
}

type CommandFilter struct {
	MachineID, BatchID, Status string
	Limit                      int
}

func (s *SQLite) ListCommands(ctx context.Context, f CommandFilter) ([]Command, error) {
	q := `SELECT ` + commandCols + ` FROM commands c JOIN command_batches b ON b.batch_id = c.batch_id WHERE 1=1`
	var args []any
	if f.MachineID != "" {
		q += ` AND c.machine_id = ?`
		args = append(args, f.MachineID)
	}
	if f.BatchID != "" {
		q += ` AND c.batch_id = ?`
		args = append(args, f.BatchID)
	}
	if f.Status != "" {
		q += ` AND c.status = ?`
		args = append(args, f.Status)
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	q += ` ORDER BY c.created_at DESC, c.id LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Command{}
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateCommand runs fn on the current row in a transaction and saves status fields.
func (s *SQLite) UpdateCommand(ctx context.Context, id string, fn func(*Command) error) (Command, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Command{}, err
	}
	defer tx.Rollback()
	c, err := scanCommand(tx.QueryRowContext(ctx, `SELECT `+commandCols+` FROM commands c JOIN command_batches b ON b.batch_id = c.batch_id WHERE c.id = ?`, id))
	if err != nil {
		return c, err
	}
	if err := fn(&c); err != nil {
		return c, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE commands SET status=?, exit_code=?, error=?, accepted_at=?, finished_at=?, duration_ms=?, stdout_truncated=?, stderr_truncated=? WHERE id=?`,
		c.Status, c.ExitCode, c.Error, ntv(c.AcceptedAt), ntv(c.FinishedAt), c.DurationMs, c.StdoutTruncated, c.StderrTruncated, id)
	if err != nil {
		return c, err
	}
	return c, tx.Commit()
}

// ExpireQueued marks queued commands whose window passed as expired and returns them.
func (s *SQLite) ExpireQueued(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM commands WHERE status = 'queued' AND queued_until IS NOT NULL AND queued_until < ?`, ms(now))
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		msg := "not delivered before the batch expired"
		if _, err := s.db.ExecContext(ctx, `UPDATE commands SET status = 'expired', error = ?, finished_at = ? WHERE id = ? AND status = 'queued'`, msg, ms(now), id); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// MaxOutputPerStream is how much output the hub keeps per stream (SPEC §6).
const MaxOutputPerStream = 1 << 20

// AppendOutput stores a chunk unless the stream already holds MaxOutputPerStream.
// It reports whether the chunk was stored (false = truncated, duplicate, or
// a stream other than stdout and stderr: the cap is per stream).
func (s *SQLite) AppendOutput(ctx context.Context, commandID, stream string, seq int64, chunk string, at time.Time) (bool, error) {
	if stream != "stdout" && stream != "stderr" {
		return false, nil
	}
	var size int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(CAST(chunk AS BLOB))), 0) FROM command_output WHERE command_id = ? AND stream = ?`, commandID, stream).Scan(&size); err != nil {
		return false, err
	}
	if size+int64(len(chunk)) > MaxOutputPerStream {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO command_output(command_id, stream, seq, chunk, at) VALUES (?,?,?,?,?)`, commandID, stream, seq, chunk, ms(at))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func (s *SQLite) GetOutput(ctx context.Context, commandID string) (stdout, stderr string, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT stream, chunk FROM command_output WHERE command_id = ? ORDER BY stream, seq`, commandID)
	if err != nil {
		return "", "", err
	}
	defer rows.Close()
	var out, errb []byte
	for rows.Next() {
		var stream, chunk string
		if err := rows.Scan(&stream, &chunk); err != nil {
			return "", "", err
		}
		if stream == "stderr" {
			errb = append(errb, chunk...)
		} else {
			out = append(out, chunk...)
		}
	}
	return string(out), string(errb), rows.Err()
}

// ---- audit ----

type Audit struct {
	ID      int64
	At      time.Time
	Actor   string
	Action  string
	Targets []string
	Kind    *string
	Args    json.RawMessage
	Summary *string
}

// AddAudit writes an audit line. It runs to completion even when ctx is
// cancelled (a client that hung up after its change was made): what was
// done must be in the log either way.
func (s *SQLite) AddAudit(ctx context.Context, a Audit) error {
	ctx = context.WithoutCancel(ctx)
	targets, _ := json.Marshal(a.Targets)
	var args any
	if len(a.Args) > 0 {
		args = string(a.Args)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_log(at, actor, action, targets, kind, args, summary) VALUES (?,?,?,?,?,?,?)`,
		ms(a.At), a.Actor, a.Action, string(targets), a.Kind, args, a.Summary)
	return err
}

func (s *SQLite) ListAudit(ctx context.Context, limit int) ([]Audit, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.queryAudit(ctx, `SELECT id, at, actor, action, targets, kind, args, summary FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
}

// ListAuditByAction lists the newest entries of one action (e.g. the
// notification API's "notify.message"), newest first.
func (s *SQLite) ListAuditByAction(ctx context.Context, action string, limit int) ([]Audit, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.queryAudit(ctx, `SELECT id, at, actor, action, targets, kind, args, summary FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT ?`, action, limit)
}

func (s *SQLite) queryAudit(ctx context.Context, query string, args ...any) ([]Audit, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Audit{}
	for rows.Next() {
		var a Audit
		var at int64
		var targets string
		var args sql.NullString
		if err := rows.Scan(&a.ID, &at, &a.Actor, &a.Action, &targets, &a.Kind, &args, &a.Summary); err != nil {
			return nil, err
		}
		a.At = time.UnixMilli(at).UTC()
		json.Unmarshal([]byte(targets), &a.Targets)
		if args.Valid {
			a.Args = json.RawMessage(args.String)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// decodeAccess reads admin_keys.access (NULL: the role's preset). A value
// that doesn't decode grants nothing: an empty, non-nil access.
func decodeAccess(v sql.NullString) []protocol.AccessGrant {
	if !v.Valid {
		return nil
	}
	var a []protocol.AccessGrant
	if err := json.Unmarshal([]byte(v.String), &a); err != nil || a == nil {
		return []protocol.AccessGrant{}
	}
	return a
}
