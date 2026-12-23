package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrCode means an invite code that doesn't exist, was used or ran out. Which isn't said, so
// that nobody can learn anything by guessing.
var ErrCode = errors.New("that code doesn't work. Codes work once, within an hour of being made")

// ErrTaken means a collector of that name has already joined.
var ErrTaken = errors.New("a collector of that name has joined already. Remove it first: smm server remove <name>")

// Collector is one that has joined the server.
type Collector struct {
	Name    string    `json:"name"`
	Joined  time.Time `json:"joined"`
	Seen    time.Time `json:"last_heard_from,omitzero"`
	Removed time.Time `json:"removed,omitzero"`
	// Reported is when its latest report or upload came. Kind says which it was
	Reported time.Time `json:"reported,omitzero"`
	Kind     string    `json:"kind,omitempty"`
}

// Invite keeps the hash of a code that lets a collector of that name join until expires.
func (s *Store) Invite(ctx context.Context, name, hash string, now, expires time.Time) error {
	if c, err := s.collector(ctx, name); err == nil && c.Removed.IsZero() {
		return ErrTaken
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO invites (hash, name, made, expires) VALUES (?, ?, ?, ?)", hash, name, stamp(now), stamp(expires))
	return err
}

// Join uses up a code and keeps the hash of the collector's key. A removed collector of the
// same name is replaced.
func (s *Store) Join(ctx context.Context, codeHash, keyHash string, now time.Time) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	err = tx.QueryRowContext(ctx, "SELECT name FROM invites WHERE hash = ? AND used = '' AND expires > ?", codeHash, stamp(now)).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrCode
	} else if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE invites SET used = ? WHERE hash = ?", stamp(now), codeHash); err != nil {
		return "", err
	}
	var removed string
	switch err := tx.QueryRowContext(ctx, "SELECT removed FROM collectors WHERE name = ?", name).Scan(&removed); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return "", err
	case removed == "":
		return "", ErrTaken
	default:
		if _, err := tx.ExecContext(ctx, "DELETE FROM collectors WHERE name = ?", name); err != nil {
			return "", err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO collectors (name, key_hash, joined) VALUES (?, ?, ?)", name, keyHash, stamp(now)); err != nil {
		return "", err
	}
	return name, tx.Commit()
}

// Heard finds the collector with a key and notes that it was heard from. A removed one or a
// key nobody has is sql.ErrNoRows.
func (s *Store) Heard(ctx context.Context, keyHash string, now time.Time) (Collector, error) {
	var name string
	err := s.db.QueryRowContext(ctx, "UPDATE collectors SET seen = ? WHERE key_hash = ? AND removed = '' RETURNING name", stamp(now), keyHash).Scan(&name)
	if err != nil {
		return Collector{}, err
	}
	return s.collector(ctx, name)
}

// Removed reports whether a key belonged to a collector that was removed, so that it can be told.
func (s *Store) Removed(ctx context.Context, keyHash string) bool {
	var removed string
	err := s.db.QueryRowContext(ctx, "SELECT removed FROM collectors WHERE key_hash = ?", keyHash).Scan(&removed)
	return err == nil && removed != ""
}

// Remove takes a collector's key away at once. Its history stays.
func (s *Store) Remove(ctx context.Context, name string, now time.Time) error {
	r, err := s.db.ExecContext(ctx, "UPDATE collectors SET removed = ? WHERE name = ? AND removed = ''", stamp(now), name)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	_, err = s.db.ExecContext(ctx, "UPDATE invites SET used = ? WHERE name = ? AND used = ''", stamp(now), name)
	if err != nil {
		return err
	}
	// without its report, its machine drops out of the next check and its verdicts are closed as gone
	_, err = s.db.ExecContext(ctx, "DELETE FROM reports WHERE collector = ?; DELETE FROM questions WHERE collector = ?", name, name)
	return err
}

// Collectors gives every one, those still joined first.
func (s *Store) Collectors(ctx context.Context) ([]Collector, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.name, c.joined, c.seen, c.removed, coalesce(r.at, ''), coalesce(r.kind, '')
		FROM collectors c LEFT JOIN reports r ON r.collector = c.name ORDER BY c.removed != '', c.name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Collector
	for rows.Next() {
		var c Collector
		var joined, seen, removed, reported string
		if err := rows.Scan(&c.Name, &joined, &seen, &removed, &reported, &c.Kind); err != nil {
			return nil, err
		}
		c.Joined, c.Seen, c.Removed, c.Reported = parse(joined), parse(seen), parse(removed), parse(reported)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) collector(ctx context.Context, name string) (Collector, error) {
	return scanCollector(s.db.QueryRowContext(ctx, "SELECT name, joined, seen, removed FROM collectors WHERE name = ?", name))
}

func scanCollector(row interface{ Scan(...any) error }) (Collector, error) {
	var c Collector
	var joined, seen, removed string
	if err := row.Scan(&c.Name, &joined, &seen, &removed); err != nil {
		return c, err
	}
	c.Joined, c.Seen, c.Removed = parse(joined), parse(seen), parse(removed)
	return c, nil
}
