package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Alerted is what the server last told you about one CVE on one system.
type Alerted struct {
	Spot
	Urgency assess.Urgency
	Fix     string
	Sent    time.Time
}

// Alerted gives everything that has been sent and is still remembered.
func (s *Store) Alerted(ctx context.Context) (map[Spot]Alerted, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT cve, system, urgency, fix, sent FROM alerts")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[Spot]Alerted{}
	for rows.Next() {
		var a Alerted
		var sent string
		if err := rows.Scan(&a.CVE, &a.System, &a.Urgency, &a.Fix, &sent); err != nil {
			return nil, err
		}
		a.Sent = parse(sent)
		out[a.Spot] = a
	}
	return out, rows.Err()
}

// Alert remembers what was sent, in place of what was sent before about the same spots.
func (s *Store) Alert(ctx context.Context, sent []Alerted) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, a := range sent {
		if _, err := tx.ExecContext(ctx, `INSERT INTO alerts (cve, system, urgency, fix, sent) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (cve, system) DO UPDATE SET urgency = excluded.urgency, fix = excluded.fix, sent = excluded.sent`,
			a.CVE, a.System, string(a.Urgency), a.Fix, stamp(a.Sent)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Forget drops what was sent about spots that are closed, so that they're sent again if they open.
func (s *Store) Forget(ctx context.Context, spots []Spot) error {
	for _, p := range spots {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM alerts WHERE cve = ? AND system = ?", p.CVE, p.System); err != nil {
			return err
		}
	}
	return nil
}

// State gives one of the server's small facts. It's "" if it has never been set.
func (s *Store) State(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM server_state WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetState keeps one of the server's small facts.
func (s *Store) SetState(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO server_state (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value)
	return err
}
