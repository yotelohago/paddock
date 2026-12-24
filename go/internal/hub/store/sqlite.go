package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type SQLite struct {
	db   *sql.DB
	path string
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens (creating if needed) the database at path and applies migrations.
func OpenSQLite(ctx context.Context, path string) (*SQLite, error) {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	// One writer avoids SQLITE_BUSY; the hub's load is tiny.
	db.SetMaxOpenConns(1)
	s := &SQLite{db: db, path: path}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *SQLite) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	var current int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}
	// A database written by a newer Paddock: refuse, rather than run on
	// tables this version doesn't know (and maybe damage them).
	if current > len(migrations) {
		return fmt.Errorf("%w: the database is at schema %d, this hub knows up to %d. Install the newer Paddock again, or restore a backup made with this version",
			ErrNewerSchema, current, len(migrations))
	}
	// Before changing an existing database, keep a copy next to it (the last
	// three are kept): an upgrade that goes wrong can be undone by hand.
	if current > 0 && current < len(migrations) && s.path != "" && s.path != ":memory:" {
		if err := s.preMigrationCopy(ctx, current); err != nil {
			return fmt.Errorf("copy before upgrading the database: %w", err)
		}
	}
	for i := current; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, i+1, time.Now().UnixMilli()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ErrNewerSchema: the database comes from a newer Paddock.
var ErrNewerSchema = errors.New("database from a newer Paddock")

// SchemaVersion is the number of migrations this build knows.
func SchemaVersion() int { return len(migrations) }

// beforeCopy runs once a pre-migration copy's file exists, before anything
// is written to it (tests).
var beforeCopy = func(path string) {}

func (s *SQLite) preMigrationCopy(ctx context.Context, from int) error {
	dir, base := filepath.Split(s.path)
	dest := filepath.Join(dir, fmt.Sprintf("%s.before-schema-%d-%s", base, from+1, time.Now().UTC().Format("20060102-150405")))
	// The copy holds everything the database does: private from its first
	// byte. VACUUM INTO writes into an existing empty file and keeps its
	// mode (it would create one with the umask's, readable by others).
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	beforeCopy(dest)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dest); err != nil {
		os.Remove(dest)
		return err
	}
	os.Chmod(dest, 0o600)
	old, _ := filepath.Glob(filepath.Join(dir, base+".before-schema-*"))
	sort.Strings(old)
	for len(old) > 3 {
		os.Remove(old[0])
		old = old[1:]
	}
	return nil
}

func (s *SQLite) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *SQLite) Close() error                   { return s.db.Close() }

// ---- time helpers (unix ms) ----

func ms(t time.Time) int64 { return t.UTC().UnixMilli() }

// nt adapts *time.Time to a nullable INTEGER column.
type nt struct{ p **time.Time }

func (n nt) Scan(v any) error {
	switch x := v.(type) {
	case nil:
		*n.p = nil
	case int64:
		t := time.UnixMilli(x).UTC()
		*n.p = &t
	default:
		return fmt.Errorf("unexpected time column type %T", v)
	}
	return nil
}

func ntv(t *time.Time) driver.Value {
	if t == nil {
		return nil
	}
	return ms(*t)
}

// ---- enrollment tokens ----

func (s *SQLite) CreateEnrollmentToken(ctx context.Context, t EnrollmentToken) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO enrollment_tokens(id, salt, hash, uses_remaining, expires_at, created_at, replace_machine_id, label, created_by) VALUES (?,?,?,?,?,?,?,?,?)`,
		t.ID, t.Salt, t.Hash, t.UsesRemaining, ms(t.ExpiresAt), ms(t.CreatedAt), t.ReplaceMachineID, t.Label, t.CreatedBy)
	return err
}

const enrollmentTokenCols = `id, salt, hash, uses_remaining, expires_at, created_at, replace_machine_id, label, created_by, used, last_used_at`

func scanEnrollmentToken(row interface{ Scan(...any) error }) (EnrollmentToken, error) {
	var t EnrollmentToken
	var expires, created int64
	var last sql.NullInt64
	if err := row.Scan(&t.ID, &t.Salt, &t.Hash, &t.UsesRemaining, &expires, &created, &t.ReplaceMachineID, &t.Label, &t.CreatedBy, &t.Used, &last); err != nil {
		return t, err
	}
	t.ExpiresAt = time.UnixMilli(expires).UTC()
	t.CreatedAt = time.UnixMilli(created).UTC()
	if last.Valid {
		l := time.UnixMilli(last.Int64).UTC()
		t.LastUsedAt = &l
	}
	return t, nil
}

func (s *SQLite) ConsumeEnrollmentToken(ctx context.Context, id string, now time.Time, verify func(TokenRecord) bool) (EnrollmentToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return EnrollmentToken{}, err
	}
	defer tx.Rollback()
	t, err := scanEnrollmentToken(tx.QueryRowContext(ctx, `SELECT `+enrollmentTokenCols+` FROM enrollment_tokens WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrTokenInvalid
	} else if err != nil {
		return t, err
	}
	if !verify(t.TokenRecord) || t.UsesRemaining <= 0 || !now.Before(t.ExpiresAt) {
		return t, ErrTokenInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses_remaining = uses_remaining - 1, used = used + 1, last_used_at = ? WHERE id = ?`, ms(now), id); err != nil {
		return t, err
	}
	return t, tx.Commit()
}

func (s *SQLite) ListEnrollmentTokens(ctx context.Context, now time.Time) ([]EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+enrollmentTokenCols+` FROM enrollment_tokens WHERE uses_remaining > 0 AND expires_at > ? ORDER BY created_at DESC`, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentToken
	for rows.Next() {
		t, err := scanEnrollmentToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLite) DeleteEnrollmentToken(ctx context.Context, id string) (EnrollmentToken, error) {
	t, err := scanEnrollmentToken(s.db.QueryRowContext(ctx, `SELECT `+enrollmentTokenCols+` FROM enrollment_tokens WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	} else if err != nil {
		return t, err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM enrollment_tokens WHERE id = ?`, id)
	return t, err
}

// ---- enrollment / agent tokens ----

// junkUUIDs are placeholder firmware UUIDs shipped by some boards; never match on them.
var junkUUIDs = map[string]bool{
	"": true, "00000000-0000-0000-0000-000000000000": true, "ffffffff-ffff-ffff-ffff-ffffffffffff": true,
	"03000200-0400-0500-0006-000700080009": true, "00020003-0004-0005-0006-000700080009": true,
}

func identityValues(p EnrollParams) []any {
	var out []any
	for _, v := range []string{p.HardwareUUID, p.FirmwareUUID, p.MachineID} {
		v = strings.ToLower(strings.TrimSpace(v))
		if !junkUUIDs[v] {
			out = append(out, v)
		}
	}
	return out
}

func nullIfEmpty(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func (s *SQLite) EnrollMachine(ctx context.Context, p EnrollParams) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	// Existing machines matching any identifier (most recently seen first).
	ids := identityValues(p)
	var matches []string
	if len(ids) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		args := append(append(append([]any{}, ids...), ids...), ids...)
		rows, err := tx.QueryContext(ctx, `SELECT id FROM machines WHERE lower(hardware_uuid) IN (`+ph+`) OR firmware_uuid IN (`+ph+`) OR machine_id IN (`+ph+`)
			ORDER BY COALESCE(last_seen_at, first_seen_at) DESC`, args...)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var id string
			rows.Scan(&id)
			matches = append(matches, id)
		}
		rows.Close()
	}

	var id string
	switch {
	case p.ReplaceMachineID != "":
		id = p.ReplaceMachineID
		var n int
		tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM machines WHERE id = ?`, id).Scan(&n)
		if n == 0 {
			return "", ErrNotFound
		}
		for _, m := range matches {
			if m != id {
				return "", ErrIdentityInUse // enrolled separately already: merge instead
			}
		}
	case len(matches) > 0:
		// Identifiers aren't secret: an existing record changes hands only
		// with proof (a token bound to it, above, or its current agent
		// token), or while its agent has never connected (an enrollment that
		// failed on the agent's side, e.g. a wrong --admin-keys, so retrying
		// works): no agent to cut off yet.
		var never bool
		tx.QueryRowContext(ctx, `SELECT connected_at IS NULL AND last_seen_at IS NULL FROM machines WHERE id = ?`, matches[0]).Scan(&never)
		switch {
		case slices.Contains(matches, p.ProvenMachineID):
			id = p.ProvenMachineID
		case never:
			id = matches[0]
		default:
			return "", ErrAlreadyEnrolled
		}
	default:
		id = p.NewMachineID
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO machines(id, hardware_uuid, serial, hostname, display_name, first_seen_at, status_changed_at) VALUES (?,?,?,?,?,?,?)`,
			id, p.HardwareUUID, p.Serial, p.Hostname, p.Hostname, ms(p.Now), ms(p.Now)); err != nil {
			return "", err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET hardware_uuid = ?, firmware_uuid = ?, machine_id = ?, serial = ?, hostname = ? WHERE id = ?`,
		p.HardwareUUID, nullIfEmpty(p.FirmwareUUID), nullIfEmpty(p.MachineID), p.Serial, p.Hostname, id); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", ErrIdentityInUse
		}
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agent_tokens SET revoked_at = ? WHERE machine_id = ? AND revoked_at IS NULL`, ms(p.Now), id); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_tokens(id, machine_id, salt, hash, created_at) VALUES (?,?,?,?,?)`,
		p.AgentToken.ID, id, p.AgentToken.Salt, p.AgentToken.Hash, ms(p.Now)); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func (s *SQLite) MergeMachines(ctx context.Context, keep, from string) error {
	if keep == from {
		return errors.New("cannot merge a machine into itself")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	k, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id = ?`, keep))
	if err != nil {
		return err
	}
	f, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id = ?`, from))
	if err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE status_events SET machine_id = ? WHERE machine_id = ?`,
		`UPDATE commands SET machine_id = ? WHERE machine_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, keep, from); err != nil {
			return err
		}
	}
	// Keep user-entered data from the predecessor where the new record has none.
	if k.DisplayName == "" || k.DisplayName == k.Hostname {
		k.DisplayName = f.DisplayName
	}
	if len(k.Tags) == 0 {
		k.Tags = f.Tags
	}
	if k.Notes == "" {
		k.Notes = f.Notes
	}
	if k.ScreenSharingHost == nil {
		k.ScreenSharingHost = f.ScreenSharingHost
	}
	first := k.FirstSeenAt
	if f.FirstSeenAt.Before(first) {
		first = f.FirstSeenAt
	}
	tags, _ := json.Marshal(k.Tags)
	if _, err := tx.ExecContext(ctx, `UPDATE machines SET display_name = ?, tags = ?, notes = ?, screen_sharing_host = ?, first_seen_at = ? WHERE id = ?`,
		k.DisplayName, string(tags), k.Notes, k.ScreenSharingHost, ms(first), keep); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM machines WHERE id = ?`, from); err != nil { // cascades tokens, inventory, samples
		return err
	}
	return tx.Commit()
}

func (s *SQLite) GetAgentToken(ctx context.Context, id string) (AgentToken, error) {
	var t AgentToken
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, machine_id, salt, hash, created_at, revoked_at FROM agent_tokens WHERE id = ?`, id).
		Scan(&t.ID, &t.MachineID, &t.Salt, &t.Hash, &created, nt{&t.RevokedAt})
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.CreatedAt = time.UnixMilli(created).UTC()
	return t, err
}

// ---- machines ----

const machineCols = `id, hardware_uuid, serial, hostname, display_name, tags, notes, screen_sharing_host, kind, os, last_seq, seq_epoch,
	os_version, os_build, agent_version, status, status_changed_at,
	console_user, idle_seconds, uptime_sec, load1, memory_pressure, disk_free_bytes,
	last_power_event, last_power_event_at,
	first_seen_at, last_seen_at, last_heartbeat_at, connected_at, disconnected_at,
	last_boot_at, last_user_activity_at, last_inventory_at`

type scanner interface{ Scan(...any) error }

func scanMachine(r scanner) (Machine, error) {
	var m Machine
	var tags string
	var first int64
	err := r.Scan(&m.ID, &m.HardwareUUID, &m.Serial, &m.Hostname, &m.DisplayName, &tags, &m.Notes, &m.ScreenSharingHost, &m.Kind, &m.OS, &m.LastSeq, &m.SeqEpoch,
		&m.OSVersion, &m.OSBuild, &m.AgentVersion, &m.Status, nt{&m.StatusChangedAt},
		&m.ConsoleUser, &m.IdleSeconds, &m.UptimeSec, &m.Load1, &m.MemoryPressure, &m.DiskFreeBytes,
		&m.LastPowerEvent, nt{&m.LastPowerEventAt},
		&first, nt{&m.LastSeenAt}, nt{&m.LastHeartbeatAt}, nt{&m.ConnectedAt}, nt{&m.DisconnectedAt},
		nt{&m.LastBootAt}, nt{&m.LastUserActivityAt}, nt{&m.LastInventoryAt})
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	if err != nil {
		return m, err
	}
	m.FirstSeenAt = time.UnixMilli(first).UTC()
	if err := json.Unmarshal([]byte(tags), &m.Tags); err != nil {
		return m, fmt.Errorf("tags: %w", err)
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	return m, nil
}

func (s *SQLite) GetMachine(ctx context.Context, id string) (Machine, error) {
	return scanMachine(s.db.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id = ?`, id))
}

func (s *SQLite) ListMachines(ctx context.Context) ([]Machine, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+machineCols+` FROM machines ORDER BY display_name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Machine{}
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLite) UpdateMachine(ctx context.Context, id string, fn func(*Machine) error) (Machine, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Machine{}, err
	}
	defer tx.Rollback()
	m, err := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id = ?`, id))
	if err != nil {
		return m, err
	}
	if err := fn(&m); err != nil {
		return m, err
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	tags, _ := json.Marshal(m.Tags)
	_, err = tx.ExecContext(ctx, `UPDATE machines SET
		serial=?, hostname=?, display_name=?, tags=?, notes=?, screen_sharing_host=?, kind=?, os=?, last_seq=?, seq_epoch=?,
		os_version=?, os_build=?, agent_version=?, status=?, status_changed_at=?,
		console_user=?, idle_seconds=?, uptime_sec=?, load1=?, memory_pressure=?, disk_free_bytes=?,
		last_power_event=?, last_power_event_at=?,
		last_seen_at=?, last_heartbeat_at=?, connected_at=?, disconnected_at=?,
		last_boot_at=?, last_user_activity_at=?, last_inventory_at=?
		WHERE id=?`,
		m.Serial, m.Hostname, m.DisplayName, string(tags), m.Notes, m.ScreenSharingHost, m.Kind, m.OS, m.LastSeq, m.SeqEpoch,
		m.OSVersion, m.OSBuild, m.AgentVersion, m.Status, ntv(m.StatusChangedAt),
		m.ConsoleUser, m.IdleSeconds, m.UptimeSec, m.Load1, m.MemoryPressure, m.DiskFreeBytes,
		m.LastPowerEvent, ntv(m.LastPowerEventAt),
		ntv(m.LastSeenAt), ntv(m.LastHeartbeatAt), ntv(m.ConnectedAt), ntv(m.DisconnectedAt),
		ntv(m.LastBootAt), ntv(m.LastUserActivityAt), ntv(m.LastInventoryAt),
		id)
	if err != nil {
		return m, err
	}
	return m, tx.Commit()
}

func (s *SQLite) DeleteMachine(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM machines WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) MarkAllDisconnected(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE machines SET disconnected_at = ? WHERE connected_at IS NOT NULL AND (disconnected_at IS NULL OR connected_at > disconnected_at)`,
		ms(now))
	return err
}

// ---- inventory ----

func (s *SQLite) SetInventory(ctx context.Context, machineID string, collectedAt time.Time, data []byte) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO inventory(machine_id, collected_at, data) VALUES (?,?,?)
		 ON CONFLICT(machine_id) DO UPDATE SET collected_at = excluded.collected_at, data = excluded.data`,
		machineID, ms(collectedAt), string(data))
	return err
}

func (s *SQLite) GetInventory(ctx context.Context, machineID string) ([]byte, error) {
	var data string
	err := s.db.QueryRowContext(ctx, `SELECT data FROM inventory WHERE machine_id = ?`, machineID).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return []byte(data), err
}

// ---- status events ----

func (s *SQLite) AddStatusEvent(ctx context.Context, e StatusEvent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO status_events(machine_id, from_status, to_status, at, reason) VALUES (?,?,?,?,?)`,
		e.MachineID, e.From, e.To, ms(e.At), e.Reason)
	return err
}

func (s *SQLite) ListStatusEvents(ctx context.Context, machineID string, since time.Time) ([]StatusEvent, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT machine_id, from_status, to_status, at, reason FROM status_events WHERE machine_id = ? AND at >= ? ORDER BY at, id`,
		machineID, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatusEvent{}
	for rows.Next() {
		var e StatusEvent
		var at int64
		if err := rows.Scan(&e.MachineID, &e.From, &e.To, &at, &e.Reason); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(at).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLite) PruneStatusEvents(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM status_events WHERE at < ?`, ms(before))
	return err
}

func (s *SQLite) ReplaceStatusEvents(ctx context.Context, machineID string, from, to time.Time, reason string, evs []StatusEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM status_events WHERE machine_id = ? AND reason = ? AND at > ? AND at < ?`,
		machineID, reason, ms(from), ms(to)); err != nil {
		return err
	}
	for _, e := range evs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO status_events(machine_id, from_status, to_status, at, reason) VALUES (?,?,?,?,?)`,
			e.MachineID, e.From, e.To, ms(e.At), e.Reason); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- samples ----

func (s *SQLite) InsertSamples(ctx context.Context, samples []Sample) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, x := range samples {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO samples(machine_id, seq, type, sampled_at, data) VALUES (?,?,?,?,?)`,
			x.MachineID, x.Seq, x.Type, ms(x.SampledAt), string(x.Data)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) ListSamples(ctx context.Context, machineID string, from, to time.Time) ([]Sample, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT machine_id, seq, type, sampled_at, data FROM samples WHERE machine_id = ? AND sampled_at >= ? AND sampled_at <= ? ORDER BY sampled_at, seq`,
		machineID, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		var x Sample
		var at int64
		var data string
		if err := rows.Scan(&x.MachineID, &x.Seq, &x.Type, &at, &data); err != nil {
			return nil, err
		}
		x.SampledAt, x.Data = time.UnixMilli(at).UTC(), []byte(data)
		out = append(out, x)
	}
	return out, rows.Err()
}

// PruneSamples deletes samples and minute rows from before before, and any
// dated after after (an agent's clock far ahead: they'd never age out).
func (s *SQLite) PruneSamples(ctx context.Context, before, after time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM samples WHERE sampled_at < ? OR sampled_at > ?`, ms(before), ms(after)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM traffic_minutes WHERE minute < ? OR minute > ?`, ms(before), ms(after)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM metric_minutes WHERE minute < ? OR minute > ?`, ms(before), ms(after)); err != nil {
		return err
	}
	// Hourly rollups keep longer (PruneHours); only the future ones go here.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM traffic_hours WHERE hour > ?`, ms(after)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM metric_hours WHERE hour > ?`, ms(after))
	return err
}

func (s *SQLite) RollupHours(ctx context.Context, from time.Time) error {
	f := ms(from.Truncate(time.Hour))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_hours(machine_id, hour, rx_bytes, tx_bytes, secs)
		SELECT machine_id, minute - minute % 3600000, SUM(rx_bytes), SUM(tx_bytes), SUM(secs)
		FROM traffic_minutes WHERE minute >= ? GROUP BY machine_id, minute - minute % 3600000
		ON CONFLICT(machine_id, hour) DO UPDATE SET rx_bytes = excluded.rx_bytes, tx_bytes = excluded.tx_bytes, secs = excluded.secs`, f); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO metric_hours(machine_id, hour, cpu_n, cpu, user, system, iowait_n, iowait, steal_n, steal, mem_n, mem, cache_n, cache, disk_n, disk,
			io_n, io_read, io_write, io_ops_n, io_read_ops, io_write_ops)
		SELECT machine_id, minute - minute % 3600000, SUM(cpu_n), SUM(cpu), SUM(user), SUM(system), SUM(iowait_n), SUM(iowait), SUM(steal_n), SUM(steal),
			SUM(mem_n), SUM(mem), SUM(cache_n), SUM(cache), SUM(disk_n), SUM(disk),
			SUM(io_n), SUM(io_read), SUM(io_write), SUM(io_ops_n), SUM(io_read_ops), SUM(io_write_ops)
		FROM metric_minutes WHERE minute >= ? GROUP BY machine_id, minute - minute % 3600000
		ON CONFLICT(machine_id, hour) DO UPDATE SET cpu_n = excluded.cpu_n, cpu = excluded.cpu, user = excluded.user, system = excluded.system,
			iowait_n = excluded.iowait_n, iowait = excluded.iowait, steal_n = excluded.steal_n, steal = excluded.steal,
			mem_n = excluded.mem_n, mem = excluded.mem, cache_n = excluded.cache_n, cache = excluded.cache, disk_n = excluded.disk_n, disk = excluded.disk,
			io_n = excluded.io_n, io_read = excluded.io_read, io_write = excluded.io_write,
			io_ops_n = excluded.io_ops_n, io_read_ops = excluded.io_read_ops, io_write_ops = excluded.io_write_ops`, f); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) ListTrafficHours(ctx context.Context, machineID string, from, to time.Time) ([]TrafficMinute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hour, rx_bytes, tx_bytes, secs FROM traffic_hours WHERE machine_id = ? AND hour >= ? AND hour <= ? ORDER BY hour`,
		machineID, ms(from.Truncate(time.Hour)), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficMinute
	for rows.Next() {
		r := TrafficMinute{MachineID: machineID}
		var h int64
		if err := rows.Scan(&h, &r.RxBytes, &r.TxBytes, &r.Secs); err != nil {
			return nil, err
		}
		r.Minute = time.UnixMilli(h).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) ListMetricHours(ctx context.Context, machineID string, from, to time.Time) ([]MetricMinute, error) {
	return s.listMetrics(ctx, "metric_hours", "hour", machineID, from.Truncate(time.Hour), to)
}

func (s *SQLite) PruneHours(ctx context.Context, before time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM traffic_hours WHERE hour < ?`, ms(before)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM metric_hours WHERE hour < ?`, ms(before))
	return err
}

func (s *SQLite) AddMetricMinute(ctx context.Context, m MetricMinute) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO metric_minutes(machine_id, minute, cpu_n, cpu, user, system, iowait_n, iowait, steal_n, steal, mem_n, mem, cache_n, cache, disk_n, disk,
			io_n, io_read, io_write, io_ops_n, io_read_ops, io_write_ops)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(machine_id, minute) DO UPDATE SET
			cpu_n = cpu_n + excluded.cpu_n, cpu = cpu + excluded.cpu, user = user + excluded.user, system = system + excluded.system,
			iowait_n = iowait_n + excluded.iowait_n, iowait = iowait + excluded.iowait,
			steal_n = steal_n + excluded.steal_n, steal = steal + excluded.steal,
			mem_n = mem_n + excluded.mem_n, mem = mem + excluded.mem,
			cache_n = cache_n + excluded.cache_n, cache = cache + excluded.cache,
			disk_n = disk_n + excluded.disk_n, disk = disk + excluded.disk,
			io_n = io_n + excluded.io_n, io_read = io_read + excluded.io_read, io_write = io_write + excluded.io_write,
			io_ops_n = io_ops_n + excluded.io_ops_n, io_read_ops = io_read_ops + excluded.io_read_ops, io_write_ops = io_write_ops + excluded.io_write_ops`,
		m.MachineID, ms(m.Minute), m.CPUN, m.CPU, m.User, m.System, m.IOWaitN, m.IOWait, m.StealN, m.Steal, m.MemN, m.Mem, m.CacheN, m.Cache, m.DiskN, m.Disk,
		m.ION, m.IORead, m.IOWrite, m.IOOpsN, m.IOReadOps, m.IOWriteOps)
	return err
}

func (s *SQLite) ListMetricMinutes(ctx context.Context, machineID string, from, to time.Time) ([]MetricMinute, error) {
	return s.listMetrics(ctx, "metric_minutes", "minute", machineID, from, to)
}

// listMetrics reads metric_minutes or metric_hours (fixed names, never input).
func (s *SQLite) listMetrics(ctx context.Context, table, col, machineID string, from, to time.Time) ([]MetricMinute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+col+`, cpu_n, cpu, user, system, iowait_n, iowait, steal_n, steal, mem_n, mem, cache_n, cache, disk_n, disk,
			io_n, io_read, io_write, io_ops_n, io_read_ops, io_write_ops
		FROM `+table+` WHERE machine_id = ? AND `+col+` >= ? AND `+col+` <= ? ORDER BY `+col, machineID, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricMinute
	for rows.Next() {
		r := MetricMinute{MachineID: machineID}
		var m int64
		if err := rows.Scan(&m, &r.CPUN, &r.CPU, &r.User, &r.System, &r.IOWaitN, &r.IOWait, &r.StealN, &r.Steal, &r.MemN, &r.Mem,
			&r.CacheN, &r.Cache, &r.DiskN, &r.Disk, &r.ION, &r.IORead, &r.IOWrite, &r.IOOpsN, &r.IOReadOps, &r.IOWriteOps); err != nil {
			return nil, err
		}
		r.Minute = time.UnixMilli(m).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) AddTrafficMinutes(ctx context.Context, rows []TrafficMinute) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range rows {
		if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_minutes(machine_id, minute, rx_bytes, tx_bytes, secs) VALUES (?,?,?,?,?)
			ON CONFLICT(machine_id, minute) DO UPDATE SET rx_bytes = rx_bytes + excluded.rx_bytes, tx_bytes = tx_bytes + excluded.tx_bytes, secs = secs + excluded.secs`,
			r.MachineID, ms(r.Minute), r.RxBytes, r.TxBytes, r.Secs); err != nil {
			if strings.Contains(err.Error(), "FOREIGN KEY") {
				continue // the machine was removed meanwhile
			}
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) ListTrafficMinutes(ctx context.Context, machineID string, from, to time.Time) ([]TrafficMinute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT minute, rx_bytes, tx_bytes, secs FROM traffic_minutes WHERE machine_id = ? AND minute >= ? AND minute <= ? ORDER BY minute`,
		machineID, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficMinute
	for rows.Next() {
		r := TrafficMinute{MachineID: machineID}
		var m int64
		if err := rows.Scan(&m, &r.RxBytes, &r.TxBytes, &r.Secs); err != nil {
			return nil, err
		}
		r.Minute = time.UnixMilli(m).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- hub sessions ----

func (s *SQLite) StartHubSession(ctx context.Context, now time.Time) (int64, *time.Time, error) {
	var prev *time.Time
	var alive, stopped sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT last_alive_at, stopped_at FROM hub_sessions ORDER BY id DESC LIMIT 1`).Scan(&alive, &stopped)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return 0, nil, err
	default:
		t := time.UnixMilli(alive.Int64).UTC()
		if stopped.Valid {
			t = time.UnixMilli(stopped.Int64).UTC()
		}
		prev = &t
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO hub_sessions(started_at, last_alive_at) VALUES (?, ?)`, ms(now), ms(now))
	if err != nil {
		return 0, nil, err
	}
	id, err := res.LastInsertId()
	return id, prev, err
}

func (s *SQLite) TouchHubSession(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hub_sessions SET last_alive_at = ? WHERE id = ?`, ms(now), id)
	return err
}

func (s *SQLite) StopHubSession(ctx context.Context, id int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hub_sessions SET last_alive_at = ?, stopped_at = ? WHERE id = ?`, ms(now), ms(now), id)
	return err
}

func (s *SQLite) HubDowntime(ctx context.Context, from, to time.Time) ([]Interval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT started_at, COALESCE(stopped_at, last_alive_at) FROM hub_sessions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Interval
	var prevEnd *time.Time
	for rows.Next() {
		var start, end int64
		if err := rows.Scan(&start, &end); err != nil {
			return nil, err
		}
		st := time.UnixMilli(start).UTC()
		if prevEnd != nil && st.After(*prevEnd) && st.After(from) && prevEnd.Before(to) {
			out = append(out, Interval{Start: *prevEnd, End: st})
		}
		e := time.UnixMilli(end).UTC()
		prevEnd = &e
	}
	return out, rows.Err()
}

// Snapshot writes a consistent copy of the database to dest (which must not
// exist), while the hub keeps running. Used by hub backups.
func (s *SQLite) Snapshot(ctx context.Context, dest string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, dest)
	return err
}

// PruneCommands deletes finished commands (and their output) created before
// a time; queued and running ones stay. Their signed batches (with the
// script bodies) go too once no command needs them and they have expired
// (an expired batch can't be replayed, so its id isn't needed either), and
// so do decided or expired MCP proposals from before then.
func (s *SQLite) PruneCommands(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM commands WHERE created_at < ? AND finished_at IS NOT NULL`, ms(before))
	if err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM command_batches WHERE expires_at < ?
		AND NOT EXISTS (SELECT 1 FROM commands c WHERE c.batch_id = command_batches.batch_id)`, ms(before)); err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM mcp_proposals WHERE created_at < ? AND status != 'pending'`, ms(before)); err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PrunePairingCodes deletes pairing codes that expired before a time, used
// or not (only salted hashes, but nothing needs them).
func (s *SQLite) PrunePairingCodes(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM pairing_codes WHERE expires_at < ?`, ms(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneAudit deletes audit entries older than a time.
func (s *SQLite) PruneAudit(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE at < ?`, ms(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
