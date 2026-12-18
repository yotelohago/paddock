package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Load-test recordings (SPEC §23).

const loadTestCols = `id, name, note, port, machines, created_by, started_at, ends_by, ended_at, stop_reason,
	(SELECT COUNT(*) FROM load_test_samples WHERE test_id = load_tests.id)`

func scanLoadTest(row interface{ Scan(...any) error }) (LoadTest, error) {
	var t LoadTest
	var machines string
	var started, endsBy int64
	var ended sql.NullInt64
	var reason sql.NullString
	if err := row.Scan(&t.ID, &t.Name, &t.Note, &t.Port, &machines, &t.CreatedBy, &started, &endsBy, &ended, &reason, &t.Samples); err != nil {
		return t, err
	}
	t.Machines = []byte(machines)
	t.StartedAt, t.EndsBy = time.UnixMilli(started).UTC(), time.UnixMilli(endsBy).UTC()
	if ended.Valid {
		e := time.UnixMilli(ended.Int64).UTC()
		t.EndedAt = &e
	}
	t.StopReason = reason.String
	return t, nil
}

func (s *SQLite) CreateLoadTest(ctx context.Context, t LoadTest) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO load_tests(id, name, note, port, machines, created_by, started_at, ends_by) VALUES (?,?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Note, t.Port, string(t.Machines), t.CreatedBy, ms(t.StartedAt), ms(t.EndsBy))
	return err
}

func (s *SQLite) GetLoadTest(ctx context.Context, id string) (LoadTest, error) {
	t, err := scanLoadTest(s.db.QueryRowContext(ctx, `SELECT `+loadTestCols+` FROM load_tests WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *SQLite) ListLoadTests(ctx context.Context) ([]LoadTest, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+loadTestCols+` FROM load_tests ORDER BY started_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoadTest
	for rows.Next() {
		t, err := scanLoadTest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *SQLite) EndLoadTest(ctx context.Context, id string, at time.Time, reason string) (LoadTest, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE load_tests SET ended_at = ?, stop_reason = ? WHERE id = ? AND ended_at IS NULL`, ms(at), reason, id)
	if err != nil {
		return LoadTest{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return LoadTest{}, ErrNotFound
	}
	return s.GetLoadTest(ctx, id)
}

func (s *SQLite) DeleteLoadTest(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM load_tests WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) AddLoadTestSamples(ctx context.Context, samples []LoadTestSample) error {
	if len(samples) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, x := range samples {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO load_test_samples(test_id, machine_id, at, data) VALUES (?,?,?,?)`,
			x.TestID, x.MachineID, ms(x.At), string(x.Data)); err != nil {
			if strings.Contains(err.Error(), "FOREIGN KEY") {
				continue // the recording was deleted meanwhile
			}
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) ListLoadTestSamples(ctx context.Context, testID string) ([]LoadTestSample, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT machine_id, at, data FROM load_test_samples WHERE test_id = ? ORDER BY machine_id, at`, testID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoadTestSample
	for rows.Next() {
		x := LoadTestSample{TestID: testID}
		var at int64
		var data string
		if err := rows.Scan(&x.MachineID, &at, &data); err != nil {
			return nil, err
		}
		x.At, x.Data = time.UnixMilli(at).UTC(), []byte(data)
		out = append(out, x)
	}
	return out, rows.Err()
}
