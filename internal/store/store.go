// Package store keeps what smm found: verdicts with their evidence, what each run covered and
// what code dropped.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // a database in a file, with no C needed

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

//go:embed schema.sql
var schema string

// upgrades take a database from one version to the next. The first makes it. Those that have
// been released never change.
var upgrades = []string{
	schema,
	// what was installed, so that a drop can be judged once the answer is known
	"ALTER TABLE dropped ADD COLUMN detail TEXT NOT NULL DEFAULT '{}';",
	// what somebody has dealt with for now, with how things stood then
	`CREATE TABLE mutes (
		cve TEXT NOT NULL REFERENCES cves, system TEXT NOT NULL, software TEXT NOT NULL, at TEXT NOT NULL, until TEXT NOT NULL, reason TEXT NOT NULL,
		verdict TEXT NOT NULL, urgency TEXT NOT NULL, exploit TEXT NOT NULL, fix TEXT NOT NULL, record TEXT NOT NULL,
		ended TEXT NOT NULL DEFAULT '', PRIMARY KEY (cve, system)
	);`,
	// which rules its open verdicts were judged by, so that better ones reach them too
	"ALTER TABLE cves ADD COLUMN rules TEXT NOT NULL DEFAULT '';",
	// the server's collectors and the codes that let them join. Only hashes are kept
	`CREATE TABLE invites (hash TEXT PRIMARY KEY, name TEXT NOT NULL, made TEXT NOT NULL, expires TEXT NOT NULL, used TEXT NOT NULL DEFAULT '');
	CREATE TABLE collectors (
		name TEXT PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE, joined TEXT NOT NULL, seen TEXT NOT NULL DEFAULT '', removed TEXT NOT NULL DEFAULT ''
	);`,
	// what each collector's machine runs and the fixed checks the server is waiting on. Ids are
	// never used again, so a late answer can't land on a newer question
	`CREATE TABLE reports (collector TEXT PRIMARY KEY REFERENCES collectors, at TEXT NOT NULL, version TEXT NOT NULL, machine TEXT NOT NULL);
	CREATE TABLE questions (
		id INTEGER PRIMARY KEY AUTOINCREMENT, collector TEXT NOT NULL REFERENCES collectors, setting TEXT NOT NULL, asked TEXT NOT NULL,
		answered TEXT NOT NULL DEFAULT '', fact TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT ''
	);`,
	// what the server has told you about, so that it isn't said twice, plus small facts it keeps
	`CREATE TABLE alerts (cve TEXT NOT NULL, system TEXT NOT NULL, urgency TEXT NOT NULL, fix TEXT NOT NULL, sent TEXT NOT NULL, PRIMARY KEY (cve, system));
	CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
	// whether a report is a machine's or a package list that was uploaded, such as from CI
	"ALTER TABLE reports ADD COLUMN kind TEXT NOT NULL DEFAULT 'machine';",
	// the containers on a collector's machine, as JSON, when it reads them with --docker
	"ALTER TABLE reports ADD COLUMN containers TEXT NOT NULL DEFAULT '';",
	// settings of a cluster's programs that somebody read with their own access and sent here
	`CREATE TABLE settings (system TEXT NOT NULL, setting TEXT NOT NULL, fact TEXT NOT NULL, runs TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (system, setting));`,
}

// Store is one profile's database.
type Store struct{ db *sql.DB }

// Dir is where a profile's database goes.
func Dir(profile string) (string, error) {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "smm", profile), nil
}

// Open opens a database, making it if it isn't there. It lists a system's weak spots, so only
// its owner can read it.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "smm.db")
	if f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		return nil, err
	} else if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+file+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	s := &Store{db}
	if err := s.prepare(); err != nil {
		return nil, errors.Join(fmt.Errorf("%s: %w", file, err), db.Close())
	}
	return s, nil
}

func (s *Store) prepare() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var have int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&have); err != nil {
		return err
	}
	switch {
	case have == len(upgrades):
		return nil
	case have > len(upgrades):
		return errors.New("it was made by a newer smm")
	}
	for _, u := range upgrades[have:] {
		if _, err := tx.Exec(u); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(upgrades))); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes it.
func (s *Store) Close() error { return s.db.Close() }

const layout = "2006-01-02T15:04:05.000Z"

func stamp(t time.Time) string { return t.UTC().Format(layout) }

func parse(s string) time.Time {
	t, _ := time.Parse(layout, s)
	return t
}

// Verdict is what holds for one CVE on one system.
type Verdict struct {
	CVE       string          `json:"cve"`
	Title     string          `json:"title"`
	Published string          `json:"published"`
	Exploit   assess.Exploit  `json:"exploit"`
	System    string          `json:"system"`
	Source    string          `json:"-"` // the system in the settings file that it's part of
	At        time.Time       `json:"at"`
	Verdict   assess.Verdict  `json:"verdict"`
	Urgency   assess.Urgency  `json:"urgency"`
	Software  string          `json:"software"`              // what would be upgraded
	Packages  string          `json:"packages"`              // with versions, to see when they change
	Fix       string          `json:"fix_version,omitempty"` // the distribution's own, once it has one
	Detail    json.RawMessage `json:"detail"`
}

// CVE is what's known about one.
type CVE struct {
	ID, Title, Published, Record string
	Exploit                      assess.Exploit
	Found, Looked                time.Time
	Rules                        string // what its open verdicts were judged by. Empty leaves it as it was
	Again                        bool   // it's only looked at again because the rules changed
}

// Save keeps new verdicts about a CVE. One that says the same as before changes nothing.
func (s *Store) Save(ctx context.Context, c CVE, verdicts []Verdict, at time.Time) (changed []Verdict, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO cves (cve, title, published, found, exploit, record, looked, rules) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (cve) DO UPDATE SET title = excluded.title, exploit = excluded.exploit, record = excluded.record, looked = excluded.looked,
		rules = CASE excluded.rules WHEN '' THEN rules ELSE excluded.rules END`,
		c.ID, c.Title, c.Published, stamp(at), string(c.Exploit), c.Record, stamp(at), c.Rules); err != nil {
		return nil, err
	}
	for _, v := range verdicts {
		var verdict, urgency, packages, fix, detail string
		err := tx.QueryRowContext(ctx, "SELECT verdict, urgency, packages, fix, detail FROM verdicts WHERE cve = ? AND system = ? AND current", c.ID, v.System).Scan(&verdict, &urgency, &packages, &fix, &detail)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		same := err == nil && verdict == string(v.Verdict) && urgency == string(v.Urgency) && packages == v.Packages && fix == v.Fix
		// by other rules the reason may be better, which is worth keeping but isn't news
		if same && (!c.Again || detail == string(v.Detail)) {
			continue
		}
		if _, err := tx.ExecContext(ctx, "UPDATE verdicts SET current = 0 WHERE cve = ? AND system = ? AND current", c.ID, v.System); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO verdicts (cve, system, source, at, verdict, urgency, software, packages, fix, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			c.ID, v.System, v.Source, stamp(at), string(v.Verdict), string(v.Urgency), v.Software, v.Packages, v.Fix, string(v.Detail)); err != nil {
			return nil, err
		}
		v.CVE, v.Title, v.Published, v.Exploit, v.At = c.ID, c.Title, c.Published, c.Exploit, at
		if !same {
			changed = append(changed, v)
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM pending WHERE cve = ?", c.ID); err != nil {
		return nil, err
	}
	return changed, tx.Commit()
}

// Current gives every verdict that holds, the newest first.
func (s *Store) Current(ctx context.Context) ([]Verdict, error) { return s.verdicts(ctx, "v.current") }

// Story gives every verdict there has been about a CVE, the oldest first.
func (s *Store) Story(ctx context.Context, cve string) ([]Verdict, error) {
	return s.verdicts(ctx, "v.cve = ?", cve)
}

func (s *Store) verdicts(ctx context.Context, where string, args ...any) ([]Verdict, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.cve, c.title, c.published, c.exploit, v.system, v.source, v.at, v.verdict, v.urgency, v.software, v.packages, v.fix, v.detail
		FROM verdicts v JOIN cves c USING (cve) WHERE `+where+` ORDER BY v.at, v.id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Verdict
	for rows.Next() {
		var v Verdict
		var at, detail string
		if err := rows.Scan(&v.CVE, &v.Title, &v.Published, &v.Exploit, &v.System, &v.Source, &at, &v.Verdict, &v.Urgency, &v.Software, &v.Packages, &v.Fix, &detail); err != nil {
			return nil, err
		}
		v.At, v.Detail = parse(at), json.RawMessage(detail)
		out = append(out, v)
	}
	return out, rows.Err()
}

// CVEs gives everything that was ever found.
func (s *Store) CVEs(ctx context.Context) (map[string]CVE, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT cve, title, published, found, exploit, record, looked, rules FROM cves")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]CVE{}
	for rows.Next() {
		var c CVE
		var found, looked string
		if err := rows.Scan(&c.ID, &c.Title, &c.Published, &found, &c.Exploit, &c.Record, &looked, &c.Rules); err != nil {
			return nil, err
		}
		c.Found, c.Looked = parse(found), parse(looked)
		out[c.ID] = c
	}
	return out, rows.Err()
}

// Drop keeps one.
func (s *Store) Drop(ctx context.Context, d Drop) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO dropped (cve, system, packages, detail, at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING", d.CVE, d.System, d.Packages, string(d.Detail), stamp(d.At))
	return err
}

// Drop is one CVE that code took for fixed on a system.
type Drop struct {
	CVE, System, Packages string
	Detail                json.RawMessage
	At                    time.Time
}

// Drops gives all of them.
func (s *Store) Drops(ctx context.Context) ([]Drop, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT cve, system, packages, detail, at FROM dropped ORDER BY at, cve")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Drop
	for rows.Next() {
		var d Drop
		var detail, at string
		if err := rows.Scan(&d.CVE, &d.System, &d.Packages, &detail, &at); err != nil {
			return nil, err
		}
		d.Detail, d.At = json.RawMessage(detail), parse(at)
		out = append(out, d)
	}
	return out, rows.Err()
}

// Every gives every verdict there has been, the oldest first.
func (s *Store) Every(ctx context.Context) ([]Verdict, error) { return s.verdicts(ctx, "true") }

// Dropped counts them since a time.
func (s *Store) Dropped(ctx context.Context, since time.Time) (n int, err error) {
	return n, s.db.QueryRowContext(ctx, "SELECT count(DISTINCT cve) FROM dropped WHERE at >= ?", stamp(since)).Scan(&n)
}

// Pend notes a CVE that matched but wasn't assessed. Until it is, nobody knows.
func (s *Store) Pend(ctx context.Context, cve, why string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO pending (cve, why, since) VALUES (?, ?, ?) ON CONFLICT (cve) DO UPDATE SET why = excluded.why", cve, why, stamp(at))
	return err
}

// Unpend forgets one, once nothing here has it any more.
func (s *Store) Unpend(ctx context.Context, cve string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM pending WHERE cve = ?", cve)
	return err
}

// Pending gives them with why.
func (s *Store) Pending(ctx context.Context) (map[string]string, error) {
	return s.pairs(ctx, "SELECT cve, why FROM pending")
}

func (s *Store) pairs(ctx context.Context, query string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// Reach is how far a system has been checked: from the first time to the last.
type Reach struct{ Began, Until time.Time }

// Reaches gives it for every system.
func (s *Store) Reaches(ctx context.Context) (map[string]Reach, error) {
	began, err := s.pairs(ctx, "SELECT source, began FROM checked")
	if err != nil {
		return nil, err
	}
	until, err := s.pairs(ctx, "SELECT source, until FROM checked")
	out := map[string]Reach{}
	for k := range began {
		out[k] = Reach{parse(began[k]), parse(until[k])}
	}
	return out, err
}

// Checked notes it.
func (s *Store) Checked(ctx context.Context, source string, r Reach) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO checked (source, began, until) VALUES (?, ?, ?) ON CONFLICT (source) DO UPDATE SET until = excluded.until", source, stamp(r.Began), stamp(r.Until))
	return err
}

// Looked notes that the distributions were asked about a CVE again.
func (s *Store) Looked(ctx context.Context, cve string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE cves SET looked = ? WHERE cve = ?", stamp(at), cve)
	return err
}

// Run is one time that smm looked.
type Run struct {
	ID                                    int64
	Started, Finished, Since              time.Time
	Published, Matched, Assessed, Systems int
	Calls                                 int // questions to Claude, counted as they're asked
	Unseen, Gaps, Kernels                 []string
	Error                                 string
}

// Start notes that a run began.
func (s *Store) Start(ctx context.Context, at, since time.Time) (int64, error) {
	r, err := s.db.ExecContext(ctx, "INSERT INTO runs (started, since) VALUES (?, ?)", stamp(at), stamp(since))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// Finish notes how it went. It's still written when the run was stopped.
func (s *Store) Finish(r Run) error {
	lists := make([]any, 0, 3)
	for _, l := range [][]string{r.Unseen, r.Gaps, r.Kernels} {
		b, err := json.Marshal(l)
		if err != nil {
			return err
		}
		lists = append(lists, string(b))
	}
	_, err := s.db.Exec("UPDATE runs SET finished = ?, since = ?, published = ?, matched = ?, assessed = ?, systems = ?, unseen = ?, gaps = ?, kernels = ?, error = ? WHERE id = ?",
		stamp(r.Finished), stamp(r.Since), r.Published, r.Matched, r.Assessed, r.Systems, lists[0], lists[1], lists[2], r.Error, r.ID)
	return err
}

// Runs gives the last few that finished, the newest first.
func (s *Store) Runs(ctx context.Context, most int) ([]Run, error) {
	return s.runs(ctx, "finished IS NOT NULL", most)
}

// Whole gives the last run that didn't fail, if there's been one.
func (s *Store) Whole(ctx context.Context) (Run, bool, error) {
	runs, err := s.runs(ctx, "finished IS NOT NULL AND coalesce(error, '') = ''", 1)
	if err != nil || len(runs) == 0 {
		return Run{}, false, err
	}
	return runs[0], true, nil
}

func (s *Store) runs(ctx context.Context, which string, most int) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, started, finished, since, published, matched, assessed, calls, systems, unseen, gaps, kernels, error
		FROM runs WHERE `+which+` ORDER BY id DESC LIMIT ?`, most)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Run
	for rows.Next() {
		var r Run
		var started, finished, since, unseen, gaps, kernels string
		if err := rows.Scan(&r.ID, &started, &finished, &since, &r.Published, &r.Matched, &r.Assessed, &r.Calls, &r.Systems, &unseen, &gaps, &kernels, &r.Error); err != nil {
			return nil, err
		}
		r.Started, r.Finished, r.Since = parse(started), parse(finished), parse(since)
		if err := errors.Join(json.Unmarshal([]byte(unseen), &r.Unseen), json.Unmarshal([]byte(gaps), &r.Gaps), json.Unmarshal([]byte(kernels), &r.Kernels)); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Call counts one Claude call and refuses it when the limit is reached. A limit of 0 is none.
func (s *Store) Call(ctx context.Context, run int64, limit int, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var used int
	if err := tx.QueryRowContext(ctx, "SELECT coalesce(sum(calls), 0) FROM runs WHERE started >= ?", stamp(now.Add(-24*time.Hour))).Scan(&used); err != nil {
		return err
	}
	if limit > 0 && used >= limit {
		return fmt.Errorf("your limit of %d questions to Claude in 24 hours has been reached (claude.daily_limit)", limit)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE runs SET calls = calls + 1 WHERE id = ?", run); err != nil {
		return err
	}
	return tx.Commit()
}

// Used gives how many Claude calls were made in the 24 hours before.
func (s *Store) Used(ctx context.Context, now time.Time) (int, error) {
	var used int
	err := s.db.QueryRowContext(ctx, "SELECT coalesce(sum(calls), 0) FROM runs WHERE started >= ?", stamp(now.Add(-24*time.Hour))).Scan(&used)
	return used, err
}

// Tidy forgets runs from before a time. Verdicts are kept.
func (s *Store) Tidy(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM runs WHERE started < ?", stamp(before))
	return err
}

// Packages joins names and versions in a fixed order.
func Packages(p []string) string { return strings.Join(p, ", ") }
