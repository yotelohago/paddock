package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func openTest(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var t0 = time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)

func TestMigrateIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	for i := 0; i < 2; i++ {
		s, err := OpenSQLite(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
}

func TestEnrollmentTokenUses(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if err := s.CreateEnrollmentToken(ctx, EnrollmentToken{TokenRecord: TokenRecord{ID: "e1", Salt: []byte("s"), Hash: []byte("h"), CreatedAt: t0}, UsesRemaining: 2, ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ok := func(TokenRecord) bool { return true }
	for i := 0; i < 2; i++ {
		if _, err := s.ConsumeEnrollmentToken(ctx, "e1", t0, ok); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	if _, err := s.ConsumeEnrollmentToken(ctx, "e1", t0, ok); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("third use: %v", err)
	}
	if list, _ := s.ListEnrollmentTokens(ctx, t0); len(list) != 0 {
		t.Fatalf("used-up token listed: %+v", list)
	}
	if err := s.CreateEnrollmentToken(ctx, EnrollmentToken{TokenRecord: TokenRecord{ID: "e2", CreatedAt: t0, Salt: []byte{}, Hash: []byte{}}, UsesRemaining: 5, ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeEnrollmentToken(ctx, "e2", t0.Add(time.Hour), ok); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := s.ConsumeEnrollmentToken(ctx, "e2", t0, func(TokenRecord) bool { return false }); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("bad secret: %v", err)
	}
}

func TestReenrollKeepsMachineAndRevokesOldToken(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	p := EnrollParams{NewMachineID: "m1", HardwareUUID: "HW-1", Serial: "S1", Hostname: "mini-01",
		AgentToken: TokenRecord{ID: "a1", Salt: []byte("s"), Hash: []byte("h")}, Now: t0}
	id, err := s.EnrollMachine(ctx, p)
	if err != nil || id != "m1" {
		t.Fatalf("enroll: %s %v", id, err)
	}
	if err := s.AddStatusEvent(ctx, StatusEvent{MachineID: "m1", From: "neverSeen", To: "online", At: t0, Reason: "connected"}); err != nil {
		t.Fatal(err)
	}
	// Its agent never connected (enrolling failed on the agent's side): a
	// plain retry takes the record over.
	p.NewMachineID, p.AgentToken.ID = "m0", "a0"
	if id, err := s.EnrollMachine(ctx, p); err != nil || id != "m1" {
		t.Fatalf("retry before the agent connected: %s %v", id, err)
	}
	connected := t0.Add(time.Minute)
	s.UpdateMachine(ctx, "m1", func(m *Machine) error { m.ConnectedAt, m.LastSeenAt = &connected, &connected; return nil })
	p.AgentToken.ID = "a1"
	s.db.Exec(`UPDATE agent_tokens SET revoked_at = NULL WHERE id = 'a1'`)
	s.db.Exec(`DELETE FROM agent_tokens WHERE id = 'a0'`)
	p.NewMachineID, p.AgentToken.ID, p.Hostname = "m2", "a2", "mini-01-renamed"
	// Once it has: identifiers alone (or proof of another record) don't take it over.
	for _, proven := range []string{"", "m9"} {
		p.ProvenMachineID = proven
		if _, err := s.EnrollMachine(ctx, p); !errors.Is(err, ErrAlreadyEnrolled) {
			t.Fatalf("proven %q: want ErrAlreadyEnrolled, got %v", proven, err)
		}
	}
	if tok, _ := s.GetAgentToken(ctx, "a1"); tok.RevokedAt != nil {
		t.Fatal("a refused enrollment revoked the agent's token")
	}
	if _, err := s.GetAgentToken(ctx, "a2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused enrollment stored its token: %v", err)
	}
	// The same installation, proving the record with its current agent token.
	p.ProvenMachineID = "m1"
	id, err = s.EnrollMachine(ctx, p)
	if err != nil || id != "m1" {
		t.Fatalf("re-enroll: %s %v", id, err)
	}
	old, _ := s.GetAgentToken(ctx, "a1")
	if old.RevokedAt == nil {
		t.Fatal("old token not revoked")
	}
	if nw, _ := s.GetAgentToken(ctx, "a2"); nw.RevokedAt != nil || nw.MachineID != "m1" {
		t.Fatalf("new token: %+v", nw)
	}
	m, _ := s.GetMachine(ctx, "m1")
	if m.Hostname != "mini-01-renamed" || m.DisplayName != "mini-01" {
		t.Fatalf("machine: %+v", m)
	}
	ev, _ := s.ListStatusEvents(ctx, "m1", t0.Add(-time.Hour))
	if len(ev) != 1 {
		t.Fatalf("history lost: %v", ev)
	}
}

func TestUpdateMachineRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "HW", AgentToken: TokenRecord{ID: "a", Salt: []byte{}, Hash: []byte{}}, Now: t0}); err != nil {
		t.Fatal(err)
	}
	user := "alex"
	idle := int64(42)
	load := 1.5
	hb := t0.Add(time.Minute)
	_, err := s.UpdateMachine(ctx, "m1", func(m *Machine) error {
		m.ConsoleUser, m.IdleSeconds, m.Load1, m.LastHeartbeatAt = &user, &idle, &load, &hb
		m.Tags = []string{"lab"}
		m.ConnectedAt = &t0
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := s.GetMachine(ctx, "m1")
	if *m.ConsoleUser != "alex" || *m.IdleSeconds != 42 || *m.Load1 != 1.5 || !m.LastHeartbeatAt.Equal(hb) || m.Tags[0] != "lab" || m.MemoryPressure != nil {
		t.Fatalf("round trip: %+v", m)
	}
	if !m.Connected() {
		t.Fatal("should be connected")
	}
	if err := s.MarkAllDisconnected(ctx, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	m, _ = s.GetMachine(ctx, "m1")
	if m.Connected() {
		t.Fatal("should be disconnected")
	}
	if err := s.DeleteMachine(ctx, "m1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMachine(ctx, "m1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if _, err := s.GetAgentToken(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token should cascade-delete: %v", err)
	}
}

func TestIdentityMatchingReplaceAndMerge(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	tok := func(id string) TokenRecord { return TokenRecord{ID: id, Salt: []byte{}, Hash: []byte{}} }
	// A Linux box enrolled with machine-id as its primary identity (agents before v3).
	id1, _ := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "MID-1", MachineID: "mid-1", Hostname: "box", AgentToken: tok("a1"), Now: t0})
	// The agent, enrolling again with its state kept (proving m1), now also
	// reports the firmware UUID; then a new machine-id → same record.
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1b", HardwareUUID: "FW-1", FirmwareUUID: "fw-1", MachineID: "mid-1", ProvenMachineID: "m1", Hostname: "box", AgentToken: tok("a2"), Now: t0})
	id3, err := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1c", HardwareUUID: "FW-1", FirmwareUUID: "fw-1", MachineID: "mid-NEW", ProvenMachineID: "m1", Hostname: "box", AgentToken: tok("a3"), Now: t0})
	if err != nil || id1 != "m1" || id3 != "m1" {
		t.Fatalf("re-enrolling should keep the record: %s %s %v", id1, id3, err)
	}
	// Matching on any identifier, without proof, once its agent connected:
	// refused, not a new record.
	seen := t0.Add(time.Minute)
	s.UpdateMachine(ctx, "m1", func(m *Machine) error { m.ConnectedAt = &seen; return nil })
	if _, err := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1d", HardwareUUID: "OTHER", MachineID: "mid-NEW", Hostname: "box", AgentToken: tok("a3x"), Now: t0}); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("machine-id match without proof: %v", err)
	}
	// Junk firmware UUIDs never match different machines.
	j1, _ := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "j1", HardwareUUID: "MID-J1", FirmwareUUID: "03000200-0400-0500-0006-000700080009", Hostname: "cheap1", AgentToken: tok("j1"), Now: t0})
	j2, _ := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "j2", HardwareUUID: "MID-J2", FirmwareUUID: "03000200-0400-0500-0006-000700080009", Hostname: "cheap2", AgentToken: tok("j2"), Now: t0})
	if j1 == j2 {
		t.Fatal("junk firmware UUID merged two machines")
	}
	// Replacement: a recreated VM (all-new identity) takes over m1 via a bound token.
	s.AddStatusEvent(ctx, StatusEvent{MachineID: "m1", From: "neverSeen", To: "online", At: t0, Reason: "connected"})
	s.UpdateMachine(ctx, "m1", func(m *Machine) error { m.Notes = "rack 2"; m.Tags = []string{"lab"}; return nil })
	rid, err := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "new", HardwareUUID: "FW-2", FirmwareUUID: "fw-2", MachineID: "mid-2", ReplaceMachineID: "m1", Hostname: "box", AgentToken: tok("a4"), Now: t0})
	if err != nil || rid != "m1" {
		t.Fatalf("replace: %s %v", rid, err)
	}
	if old, _ := s.GetAgentToken(ctx, "a3"); old.RevokedAt == nil {
		t.Fatal("old token not revoked on replace")
	}
	// Replacing a record with an identity already enrolled elsewhere → ErrIdentityInUse.
	if _, err := s.EnrollMachine(ctx, EnrollParams{NewMachineID: "x", HardwareUUID: "MID-J1", ReplaceMachineID: "m1", AgentToken: tok("a5"), Now: t0}); !errors.Is(err, ErrIdentityInUse) {
		t.Fatalf("want ErrIdentityInUse, got %v", err)
	}
	// Merge: an offline predecessor's history, notes and tags fold into the new record.
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "n2", HardwareUUID: "NEW-2", Hostname: "box2", AgentToken: tok("b1"), Now: t0.Add(time.Hour)})
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "o2", HardwareUUID: "OLD-2", Hostname: "box2", AgentToken: tok("b2"), Now: t0})
	s.UpdateMachine(ctx, "o2", func(m *Machine) error { m.Notes = "keep me"; m.DisplayName = "Build box"; return nil })
	s.AddStatusEvent(ctx, StatusEvent{MachineID: "o2", From: "online", To: "offline", At: t0, Reason: "socketClosed"})
	if err := s.MergeMachines(ctx, "n2", "o2"); err != nil {
		t.Fatal(err)
	}
	m, _ := s.GetMachine(ctx, "n2")
	ev, _ := s.ListStatusEvents(ctx, "n2", t0.Add(-time.Hour))
	if m.Notes != "keep me" || m.DisplayName != "Build box" || !m.FirstSeenAt.Equal(t0) || len(ev) != 1 {
		t.Fatalf("merged: %+v events=%v", m, ev)
	}
	if _, err := s.GetMachine(ctx, "o2"); !errors.Is(err, ErrNotFound) {
		t.Fatal("old record not removed")
	}
	if err := s.MergeMachines(ctx, "n2", "n2"); err == nil {
		t.Fatal("self-merge allowed")
	}
}

// countRows opens a database copy and counts its schema_migrations rows.
func countRows(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMigrationSafety(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "paddock.db")
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	// Pretend the database is one migration behind (undo the newest,
	// migration 19), then reopen: it's copied first.
	s.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version > ?`, SchemaVersion()-1)
	for _, q := range []string{`ALTER TABLE admin_keys DROP COLUMN access`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	// The copy is private before the database is written into it.
	var modeAtCopy os.FileMode
	beforeCopy = func(p string) {
		if fi, err := os.Stat(p); err == nil {
			modeAtCopy = fi.Mode().Perm() | 0o1000 // 01000: it existed
		}
	}
	t.Cleanup(func() { beforeCopy = func(string) {} })
	s, err = OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	copies, _ := filepath.Glob(path + ".before-schema-*")
	if len(copies) != 1 {
		t.Fatalf("pre-migration copies: %v", copies)
	}
	if modeAtCopy&0o1000 == 0 || runtime.GOOS != "windows" && modeAtCopy&0o077 != 0 {
		t.Fatalf("the copy wasn't private before it was written: %o", modeAtCopy)
	}
	if fi, _ := os.Stat(copies[0]); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("copy mode %v", fi.Mode())
	}
	if n := countRows(t, copies[0]); n < 1 {
		t.Fatalf("the copy has no migrations recorded: %d", n)
	}
	// A database from a newer Paddock is refused.
	s.db.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, 0)`, SchemaVersion()+1)
	s.Close()
	if _, err := OpenSQLite(ctx, path); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("newer schema: %v", err)
	}
}

func TestMachineSecretsOnlyNewer(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tok := func(id string) TokenRecord { return TokenRecord{ID: id, Salt: []byte{}, Hash: []byte{}} }
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "HW-1", Hostname: "box", AgentToken: tok("t1"), Now: time.Now()})
	put := func(v int64, ct string) bool {
		ok, err := s.PutMachineSecret(ctx, MachineSecret{MachineID: "m1", Name: "db", Version: v, Ciphertext: ct, Owner: "www", Actor: "Mac", UpdatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !put(2, "v2") || put(2, "again") || put(1, "older") {
		t.Fatal("only a newer version may replace a stored one")
	}
	if !put(3, "v3") {
		t.Fatal("newer refused")
	}
	l, _ := s.ListMachineSecrets(ctx, "m1")
	if len(l) != 1 || l[0].Version != 3 || l[0].Ciphertext != "v3" || l[0].Owner != "www" {
		t.Fatalf("%+v", l)
	}
	s.DeleteMachine(ctx, "m1")
	if l, _ := s.ListMachineSecrets(ctx, ""); len(l) != 0 {
		t.Fatal("rows outlived their machine")
	}
}

func TestMetricMinutesAddUpAndPrune(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "paddock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "MM-1", Hostname: "m1", AgentToken: TokenRecord{ID: "mm1", Salt: []byte{}, Hash: []byte{}}, Now: t0})
	for _, cpu := range []float64{10, 30} {
		if err := s.AddMetricMinute(ctx, MetricMinute{MachineID: "m1", Minute: t0, CPUN: 1, CPU: cpu, MemN: 1, Mem: 50,
			ION: 1, IORead: cpu * 100, IOWrite: 7, IOOpsN: 1, IOReadOps: 2, IOWriteOps: 3}); err != nil {
			t.Fatal(err)
		}
	}
	s.AddMetricMinute(ctx, MetricMinute{MachineID: "m1", Minute: t0.Add(-40 * 24 * time.Hour), DiskN: 1, Disk: 5})
	rows, _ := s.ListMetricMinutes(ctx, "m1", t0.Add(-50*24*time.Hour), t0)
	if len(rows) != 2 || rows[1].CPUN != 2 || rows[1].CPU != 40 || rows[1].MemN != 2 {
		t.Fatalf("%+v", rows)
	}
	if r := rows[1]; r.ION != 2 || r.IORead != 4000 || r.IOWrite != 14 || r.IOOpsN != 2 || r.IOReadOps != 4 || r.IOWriteOps != 6 || rows[0].ION != 0 {
		t.Fatalf("disk I/O sums: %+v", rows)
	}
	// One from an agent whose clock is a year ahead: it would never age out.
	future := t0.Add(365 * 24 * time.Hour)
	s.AddMetricMinute(ctx, MetricMinute{MachineID: "m1", Minute: future, DiskN: 1, Disk: 5})
	s.InsertSamples(ctx, []Sample{{MachineID: "m1", Seq: 9, Type: "heartbeat", SampledAt: future, Data: []byte(`{}`)},
		{MachineID: "m1", Seq: 8, Type: "heartbeat", SampledAt: t0, Data: []byte(`{}`)}})
	if err := s.PruneSamples(ctx, t0.Add(-30*24*time.Hour), t0.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.ListMetricMinutes(ctx, "m1", t0.Add(-50*24*time.Hour), future.Add(time.Hour))
	if len(rows) != 1 {
		t.Fatalf("after prune %+v", rows)
	}
	if samples, _ := s.ListSamples(ctx, "m1", t0.Add(-time.Hour), future.Add(time.Hour)); len(samples) != 1 || samples[0].Seq != 8 {
		t.Fatalf("samples after prune: %+v", samples)
	}
}

func TestRollupHours(t *testing.T) {
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "paddock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "RH-1", Hostname: "m1", AgentToken: TokenRecord{ID: "rh1", Salt: []byte{}, Hash: []byte{}}, Now: t0})
	for i := 0; i < 3; i++ { // 10:00, 10:20, 10:40 in one hour; 11:00 in the next
		at := t0.Add(time.Duration(i) * 20 * time.Minute)
		s.AddMetricMinute(ctx, MetricMinute{MachineID: "m1", Minute: at, CPUN: 1, CPU: float64(10 * (i + 1)), MemN: 1, Mem: 50, ION: 1, IORead: 100, IOWrite: 200})
		s.AddTrafficMinutes(ctx, []TrafficMinute{{MachineID: "m1", Minute: at, RxBytes: 600, TxBytes: 60, Secs: 60}})
	}
	s.AddMetricMinute(ctx, MetricMinute{MachineID: "m1", Minute: t0.Add(time.Hour), CPUN: 1, CPU: 99})
	if err := s.RollupHours(ctx, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	// Running it again recomputes instead of adding twice.
	if err := s.RollupHours(ctx, t0); err != nil {
		t.Fatal(err)
	}
	mh, _ := s.ListMetricHours(ctx, "m1", t0.Add(-time.Hour), t0.Add(2*time.Hour))
	if len(mh) != 2 || mh[0].CPUN != 3 || mh[0].CPU != 60 || mh[0].MemN != 3 || mh[1].CPU != 99 || !mh[0].Minute.Equal(t0) ||
		mh[0].ION != 3 || mh[0].IORead != 300 || mh[0].IOWrite != 600 || mh[1].ION != 0 {
		t.Fatalf("%+v", mh)
	}
	th, _ := s.ListTrafficHours(ctx, "m1", t0, t0.Add(time.Hour))
	if len(th) != 1 || th[0].RxBytes != 1800 || th[0].Secs != 180 {
		t.Fatalf("%+v", th)
	}
	// The minutes go after 30 days; the hours stay until a year.
	s.PruneSamples(ctx, t0.Add(31*24*time.Hour).Add(-30*24*time.Hour+2*time.Hour), t0.Add(32*24*time.Hour))
	s.RollupHours(ctx, t0) // nothing left to recompute from: hours untouched
	if mh, _ = s.ListMetricHours(ctx, "m1", t0, t0.Add(2*time.Hour)); len(mh) != 2 || mh[0].CPU != 60 {
		t.Fatalf("hours lost with the minutes: %+v", mh)
	}
	s.PruneHours(ctx, t0.Add(30*time.Minute))
	if mh, _ = s.ListMetricHours(ctx, "m1", t0, t0.Add(2*time.Hour)); len(mh) != 1 {
		t.Fatalf("after prune %+v", mh)
	}
}

// Migration 17 (roles, SPEC §34.2) on a database built by migrations 1–16:
// approved keys become owners with every scope; pending and removed keys
// get no role and their tokens no scopes; nothing else changes.
func TestMigration17FromV16(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "paddock.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 17 {
		t.Fatalf("this test is for migration 17; there are %d", len(migrations))
	}
	for i, m := range migrations[:16] {
		if _, err := db.ExecContext(ctx, m); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
		db.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, 0)`, i+1)
	}
	for _, q := range []string{
		`INSERT INTO admin_keys(key_id, public_key, device_name, approved, created_at, revoked_at) VALUES
			('k-approved', 'P1', 'Alex''s Mac', 1, 1, NULL),
			('k-pending', 'P2', 'Alex''s iPhone', 0, 2, NULL),
			('k-removed', 'P3', 'Old Mac', 0, 3, 4)`,
		`INSERT INTO admin_tokens(id, key_id, salt, hash, created_at, revoked_at) VALUES
			('t-approved', 'k-approved', x'00', x'00', 1, NULL),
			('t-old', 'k-approved', x'00', x'00', 1, 5),
			('t-pending', 'k-pending', x'00', x'00', 2, NULL),
			('t-removed', 'k-removed', x'00', x'00', 3, NULL)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if copies, _ := filepath.Glob(path + ".before-schema-*"); len(copies) != 1 {
		t.Fatalf("pre-migration copies: %v", copies)
	}
	keys, err := s.ListAdminKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"k-approved": "owner", "k-pending": "", "k-removed": ""}
	for _, k := range keys {
		if k.Role != want[k.KeyID] {
			t.Fatalf("%s: role %q", k.KeyID, k.Role)
		}
	}
	scopes := func(id string) string {
		var sc string
		if err := s.db.QueryRowContext(ctx, `SELECT scopes FROM admin_tokens WHERE id = ?`, id).Scan(&sc); err != nil {
			t.Fatal(err)
		}
		return sc
	}
	if got := scopes("t-approved"); got != protocol.JoinScopes(protocol.RightsOf(protocol.RoleOwner).HubScopes) {
		t.Fatalf("approved token: %q (the migration's list must match the owner row of the role table)", got)
	}
	for _, id := range []string{"t-old", "t-pending", "t-removed"} {
		if got := scopes(id); got != "" {
			t.Fatalf("%s: %q", id, got)
		}
	}
	tok, err := s.GetAdminToken(ctx, "t-approved")
	if err != nil || len(tok.Scopes) != len(protocol.HubScopes) {
		t.Fatalf("token: %+v %v", tok, err)
	}
}

// Migration 19 (SPEC §34.4) on a database at 18: additive, every key keeps
// exactly its role (no access), and access written afterwards reads back
// with the keys and their tokens.
func TestMigration19FromV18(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "paddock.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 19 {
		t.Fatalf("this test is for migration 19; there are %d", len(migrations))
	}
	for i, m := range migrations[:18] {
		if _, err := db.ExecContext(ctx, m); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
		db.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, 0)`, i+1)
	}
	for _, q := range []string{
		`INSERT INTO admin_keys(key_id, public_key, device_name, approved, created_at, revoked_at, role) VALUES
			('k-owner', 'P1', 'Alex''s Mac', 1, 1, NULL, 'owner'),
			('k-viewer', 'P2', 'Alex''s iPhone', 1, 2, NULL, 'viewer'),
			('k-pending', 'P3', 'Lab PC', 0, 3, NULL, NULL)`,
		`INSERT INTO admin_tokens(id, key_id, salt, hash, created_at, revoked_at, scopes) VALUES
			('t-owner', 'k-owner', x'00', x'00', 1, NULL, 'fleet,alarms,history,activity,vaultBlob,vaultWrite,operate,manageHub,manageAccess'),
			('t-viewer', 'k-viewer', x'00', x'00', 2, NULL, 'fleet,alarms,history,activity')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if copies, _ := filepath.Glob(path + ".before-schema-*"); len(copies) != 1 {
		t.Fatalf("pre-migration copies: %v", copies)
	}
	keys, err := s.ListAdminKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.Access != nil {
			t.Fatalf("%s: access %+v after the migration", k.KeyID, k.Access)
		}
	}
	tok, err := s.GetAdminToken(ctx, "t-viewer")
	if err != nil || tok.Role != protocol.RoleViewer || tok.Access != nil || len(tok.Scopes) != 4 {
		t.Fatalf("viewer token: %+v %v", tok, err)
	}
	// Access from a signed set: stored resolved, with the scopes it gives.
	lab := []protocol.AccessGrant{{Allow: []string{protocol.PermFleetView, protocol.PermHistoryView, protocol.PermActivityView,
		protocol.PermAlarmsView, protocol.PermCmdRefresh}, Machines: protocol.AllMachines},
		{Allow: []string{protocol.PermAlarmsHandle}, Machines: protocol.MachineScope{IDs: []string{"M1"}}}}
	if err := s.SyncRoles(ctx, map[string]KeyRights{"k-owner": {Role: protocol.RoleOwner}, "k-viewer": {Role: protocol.RoleViewer, Access: lab}}); err != nil {
		t.Fatal(err)
	}
	tok, err = s.GetAdminToken(ctx, "t-viewer")
	if err != nil || len(tok.Access) != 2 || !slices.Contains(tok.Access[1].Machines.IDs, "M1") || !slices.Contains(tok.Scopes, protocol.ScopeOperate) {
		t.Fatalf("viewer token with access: %+v %v", tok, err)
	}
	// A value that doesn't decode grants nothing.
	if _, err := s.db.ExecContext(ctx, `UPDATE admin_keys SET access = 'not json' WHERE key_id = 'k-viewer'`); err != nil {
		t.Fatal(err)
	}
	if tok, _ = s.GetAdminToken(ctx, "t-viewer"); tok.Access == nil || len(tok.Access) != 0 {
		t.Fatalf("undecodable access: %+v", tok.Access)
	}
	// Leaving the set clears it.
	if err := s.SyncRoles(ctx, map[string]KeyRights{"k-owner": {Role: protocol.RoleOwner}}); err != nil {
		t.Fatal(err)
	}
	if tok, _ = s.GetAdminToken(ctx, "t-viewer"); tok.Access != nil || tok.Role != "" || len(tok.Scopes) != 0 {
		t.Fatalf("after leaving: %+v", tok)
	}
}
