package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Report is what a collector last said its machine runs: the output of the machine script. Or
// for an upload, the package list that was sent.
type Report struct {
	Collector string
	At        time.Time
	Version   string // of the collector
	Machine   string
	Kind      string // KindMachine, KindUpload or KindCluster
	// Containers is what the collector found in the machine's containers with --docker, as JSON.
	// Empty when it wasn't asked to look. For a cluster, everything it found
	Containers string
}

// The kinds of report.
const (
	KindMachine = "machine"
	KindUpload  = "upload"  // a CycloneDX package list
	KindCluster = "cluster" // a Kubernetes cluster, with its systems in Containers
)

// Report keeps a collector's latest report in place of the one before.
func (s *Store) Report(ctx context.Context, r Report) error {
	if r.Kind == "" {
		r.Kind = KindMachine
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO reports (collector, at, version, machine, kind, containers) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (collector) DO UPDATE SET at = excluded.at, version = excluded.version, machine = excluded.machine, kind = excluded.kind,
		containers = excluded.containers`,
		r.Collector, stamp(r.At), r.Version, r.Machine, r.Kind, r.Containers)
	return err
}

// Reports gives the latest report of every collector that hasn't been removed.
func (s *Store) Reports(ctx context.Context) ([]Report, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.collector, r.at, r.version, r.machine, r.kind, r.containers FROM reports r
		JOIN collectors c ON c.name = r.collector WHERE c.removed = '' ORDER BY r.collector`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Report
	for rows.Next() {
		var r Report
		var at string
		if err := rows.Scan(&r.Collector, &at, &r.Version, &r.Machine, &r.Kind, &r.Containers); err != nil {
			return nil, err
		}
		r.At = parse(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// LatestReport gives one collector's latest report.
func (s *Store) LatestReport(ctx context.Context, collector string) (Report, error) {
	r := Report{Collector: collector}
	var at string
	err := s.db.QueryRowContext(ctx, "SELECT at, version, machine, kind, containers FROM reports WHERE collector = ?", collector).Scan(&at, &r.Version, &r.Machine, &r.Kind, &r.Containers)
	r.At = parse(at)
	return r, err
}

// Question is a fixed check that the server is waiting for a collector to answer.
type Question struct {
	ID        int64     `json:"id"`
	Collector string    `json:"-"`
	Setting   string    `json:"setting"` // such as "nginx server_tokens"
	Asked     time.Time `json:"asked"`
	Answered  time.Time `json:"-"`
	Fact      string    `json:"-"`
	Error     string    `json:"-"`
}

// ErrAnswered means an answer to a question that isn't waiting any more or is another
// collector's.
var ErrAnswered = errors.New("that question isn't waiting for this collector")

// Ask leaves a question for a collector. Questions over a day old are forgotten.
func (s *Store) Ask(ctx context.Context, collector, setting string, now time.Time) (int64, error) {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM questions WHERE asked < ?", stamp(now.Add(-24*time.Hour))); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.QueryRowContext(ctx, "INSERT INTO questions (collector, setting, asked) VALUES (?, ?, ?) RETURNING id", collector, setting, stamp(now)).Scan(&id)
	return id, err
}

// Waiting gives a collector's questions that haven't been answered and were asked after since.
func (s *Store) Waiting(ctx context.Context, collector string, since time.Time) ([]Question, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, setting, asked FROM questions WHERE collector = ? AND answered = '' AND asked >= ? ORDER BY id", collector, stamp(since))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Question
	for rows.Next() {
		q := Question{Collector: collector}
		var asked string
		if err := rows.Scan(&q.ID, &q.Setting, &asked); err != nil {
			return nil, err
		}
		q.Asked = parse(asked)
		out = append(out, q)
	}
	return out, rows.Err()
}

// Answer keeps a collector's answer: a fact as JSON or why it couldn't find out.
func (s *Store) Answer(ctx context.Context, collector string, id int64, fact, why string, now time.Time) error {
	r, err := s.db.ExecContext(ctx, "UPDATE questions SET answered = ?, fact = ?, error = ? WHERE id = ? AND collector = ? AND answered = ''", stamp(now), fact, why, id, collector)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrAnswered
	}
	return nil
}

// Asked gives a question with its answer, if it has one.
func (s *Store) Asked(ctx context.Context, id int64) (Question, error) {
	q := Question{ID: id}
	var asked, answered string
	err := s.db.QueryRowContext(ctx, "SELECT collector, setting, asked, answered, fact, error FROM questions WHERE id = ?", id).
		Scan(&q.Collector, &q.Setting, &asked, &answered, &q.Fact, &q.Error)
	if errors.Is(err, sql.ErrNoRows) {
		return q, ErrAnswered
	}
	q.Asked, q.Answered = parse(asked), parse(answered)
	return q, err
}
