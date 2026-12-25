package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Told is a setting of a program in a cluster that somebody read with their own access.
type Told struct {
	System  string
	Setting string // such as "nginx listen"
	Fact    string
	Runs    string // what the system ran then. The answer only counts while it still does
	At      time.Time
}

// Tell keeps an answer, in place of an earlier one.
func (s *Store) Tell(ctx context.Context, t Told) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (system, setting, fact, runs, at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (system, setting) DO UPDATE SET fact = excluded.fact, runs = excluded.runs, at = excluded.at`, t.System, t.Setting, t.Fact, t.Runs, stamp(t.At))
	return err
}

// Told gives an answer that was given after since.
func (s *Store) Told(ctx context.Context, system, setting string, since time.Time) (Told, bool, error) {
	t := Told{System: system, Setting: setting}
	var at string
	err := s.db.QueryRowContext(ctx, "SELECT fact, runs, at FROM settings WHERE system = ? AND setting = ? AND at > ?", system, setting, stamp(since)).Scan(&t.Fact, &t.Runs, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return t, false, nil
	}
	t.At = parse(at)
	return t, err == nil, err
}

// ForgetTold drops the answers from before a time and says how many there were.
func (s *Store) ForgetTold(ctx context.Context, before time.Time) (int64, error) {
	r, err := s.db.ExecContext(ctx, "DELETE FROM settings WHERE at <= ?", stamp(before))
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}
