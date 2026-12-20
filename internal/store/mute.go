package store

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Mute is an open verdict that somebody has dealt with for now. It keeps how things stood then,
// because it only holds while they stay that way.
type Mute struct {
	CVE, System, Software string
	At, Until             time.Time
	Reason                string
	Verdict               assess.Verdict
	Urgency               assess.Urgency
	Exploit               assess.Exploit
	Fix, Record           string
	Ended                 string // why it's over, empty while it holds
}

// Spot is one CVE on one system.
type Spot struct{ CVE, System string }

// Open reports whether a verdict is one that somebody may have to act on.
func (v Verdict) Open() bool { return v.Verdict == assess.Affected || v.Verdict == assess.NotSure }

// WorseThan reports whether a verdict is more urgent than another or surer that it's affected.
func (v Verdict) WorseThan(o Verdict) bool {
	urgency := []assess.Urgency{assess.Fine, assess.Later, assess.Soon, assess.Urgent}
	a, b := slices.Index(urgency, v.Urgency), slices.Index(urgency, o.Urgency)
	return a > b || a == b && v.Verdict == assess.Affected && o.Verdict != assess.Affected
}

// over says why a mute has ended, or nothing. Anything that got worse ends it, and so does a fix.
func (m Mute) over(v Verdict, record string, now time.Time) string {
	switch {
	case m.Ended != "":
		return m.Ended
	case v.Fix != "" && v.Fix != m.Fix:
		return "there's a fix now, " + v.Fix
	case assess.Worse(v.Exploit, m.Exploit):
		return "an exploit is now " + string(v.Exploit)
	case v.Verdict == assess.Affected && m.Verdict == assess.NotSure:
		return "it's now known to affect this"
	case v.WorseThan(Verdict{Verdict: v.Verdict, Urgency: m.Urgency}):
		return fmt.Sprintf("it went from %s to %s", m.Urgency, v.Urgency)
	case v.Fix == "" && record != m.Record:
		// no distribution has a fix, so the record is where one would show
		return "its CVE record changed"
	case !now.Before(m.Until):
		return "the time you set is up"
	}
	return ""
}

// Mute mutes verdicts that hold now. One that's muted already is muted afresh.
func (s *Store) Mute(ctx context.Context, verdicts []Verdict, until time.Time, reason string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, v := range verdicts {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO mutes (cve, system, software, at, until, reason, verdict, urgency, exploit, fix, record)
			SELECT c.cve, v.system, v.software, ?, ?, ?, v.verdict, v.urgency, c.exploit, v.fix, c.record
			FROM verdicts v JOIN cves c USING (cve) WHERE v.cve = ? AND v.system = ? AND v.current`,
			stamp(now), stamp(until), reason, v.CVE, v.System); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Unmute takes mutes away.
func (s *Store) Unmute(ctx context.Context, spots []Spot) error {
	for _, p := range spots {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM mutes WHERE cve = ? AND system = ?", p.CVE, p.System); err != nil {
			return err
		}
	}
	return nil
}

// Mutes gives those whose verdict is still open, with why for any that are over.
func (s *Store) Mutes(ctx context.Context, now time.Time) (map[Spot]Mute, error) {
	all, err := s.mutes(ctx, now)
	out := map[Spot]Mute{}
	for p, m := range all {
		if m.now.Open() {
			out[p] = m.Mute
		}
	}
	return out, err
}

type muted struct {
	Mute
	told bool // it was already over the last time
	now  Verdict
}

func (s *Store) mutes(ctx context.Context, now time.Time) (map[Spot]muted, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT m.cve, m.system, m.software, m.at, m.until, m.reason, m.verdict, m.urgency, m.exploit, m.fix, m.record, m.ended,
		v.verdict, v.urgency, v.fix, c.exploit, c.record
		FROM mutes m JOIN cves c USING (cve) JOIN verdicts v ON v.cve = m.cve AND v.system = m.system AND v.current`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[Spot]muted{}
	for rows.Next() {
		var m muted
		var at, until, record string
		if err := rows.Scan(&m.CVE, &m.System, &m.Software, &at, &until, &m.Reason, &m.Verdict, &m.Urgency, &m.Exploit, &m.Fix, &m.Record, &m.Ended,
			&m.now.Verdict, &m.now.Urgency, &m.now.Fix, &m.now.Exploit, &record); err != nil {
			return nil, err
		}
		m.At, m.Until, m.told = parse(at), parse(until), m.Ended != ""
		m.Ended = m.over(m.now, record, now)
		out[Spot{m.CVE, m.System}] = m
	}
	return out, rows.Err()
}

// EndMutes gives those that ended since it was last asked and writes down why, so that they
// stay ended. It forgets any whose verdict was closed: if that opens again, it's news.
func (s *Store) EndMutes(ctx context.Context, now time.Time) (map[Spot]bool, error) {
	all, err := s.mutes(ctx, now)
	if err != nil {
		return nil, err
	}
	ended := map[Spot]bool{}
	for p, m := range all {
		switch {
		case !m.now.Open():
			err = s.Unmute(ctx, []Spot{p})
		case m.Ended != "" && !m.told:
			ended[p] = true
			_, err = s.db.ExecContext(ctx, "UPDATE mutes SET ended = ? WHERE cve = ? AND system = ?", m.Ended, p.CVE, p.System)
		}
		if err != nil {
			return nil, err
		}
	}
	return ended, nil
}
