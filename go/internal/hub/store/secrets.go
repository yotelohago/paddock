package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type secretMeta struct {
	Format  string `json:"format,omitempty"`
	EnvName string `json:"envName,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Restart string `json:"restart,omitempty"`
}

func (s *SQLite) PutMachineSecret(ctx context.Context, m MachineSecret) (bool, error) {
	bundle, err := json.Marshal(m.Bundle)
	if err != nil {
		return false, err
	}
	meta, _ := json.Marshal(secretMeta{m.Format, m.EnvName, m.Owner, m.Restart})
	var ct *string
	if m.Ciphertext != "" {
		ct = &m.Ciphertext
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO machine_secrets(machine_id, name, version, removed, bundle, ciphertext, meta, actor, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(machine_id, name) DO UPDATE SET version=excluded.version, removed=excluded.removed, bundle=excluded.bundle,
			ciphertext=excluded.ciphertext, meta=excluded.meta, actor=excluded.actor, updated_at=excluded.updated_at
		WHERE excluded.version > machine_secrets.version`,
		m.MachineID, m.Name, m.Version, m.Removed, string(bundle), ct, string(meta), m.Actor, ms(m.UpdatedAt))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *SQLite) ListMachineSecrets(ctx context.Context, machineID string) ([]MachineSecret, error) {
	q := `SELECT machine_id, name, version, removed, bundle, ciphertext, meta, actor, updated_at FROM machine_secrets`
	args := []any{}
	if machineID != "" {
		q += ` WHERE machine_id = ?`
		args = append(args, machineID)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY machine_id, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MachineSecret
	for rows.Next() {
		var m MachineSecret
		var bundle, meta string
		var ct *string
		var updated int64
		if err := rows.Scan(&m.MachineID, &m.Name, &m.Version, &m.Removed, &bundle, &ct, &meta, &m.Actor, &updated); err != nil {
			return nil, err
		}
		var b protocol.Signed
		if err := json.Unmarshal([]byte(bundle), &b); err != nil {
			return nil, err
		}
		var mt secretMeta
		_ = json.Unmarshal([]byte(meta), &mt)
		m.Bundle, m.Format, m.EnvName, m.Owner, m.Restart = b, mt.Format, mt.EnvName, mt.Owner, mt.Restart
		if ct != nil {
			m.Ciphertext = *ct
		}
		m.UpdatedAt = time.UnixMilli(updated).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}
