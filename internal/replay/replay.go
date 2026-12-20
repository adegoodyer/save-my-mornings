// Package replay loads past vulnerabilities as they unfolded: what was public at each
// moment, sample systems and the verdicts smm should have reached.
package replay

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// The assessor's verdicts and trust, plus one for systems it never sees.
type (
	Verdict = assess.Verdict
	Trust   = assess.Trust
)

const (
	Affected            = assess.Affected
	NotAffected         = assess.NotAffected
	NotSure             = assess.NotSure
	NoMatch     Verdict = "no_match" // dropped before assessing: nothing it runs is named
)

// Case is one past vulnerability.
type Case struct {
	CVE           string     `yaml:"cve"`
	Name          string     `yaml:"name"`
	Published     time.Time  `yaml:"published"`
	ExploitPublic time.Time  `yaml:"exploit_public"`
	Documents     []Document `yaml:"documents"`
	Systems       []System   `yaml:"systems"`
}

// Document is something published about the vulnerability, in each version it had.
type Document struct {
	ID       string    `yaml:"id"`
	Trust    Trust     `yaml:"trust"`
	URL      string    `yaml:"url"`
	Versions []Version `yaml:"versions"`
}

// Version is a document's text from a moment it can be shown to have been public.
type Version struct {
	At   time.Time `yaml:"at"`
	Text string    `yaml:"text"`
	File string    `yaml:"file"` // in place of Text: a file beside case.yaml
}

// System is a made-up machine or image.
type System struct {
	Name   string        `yaml:"name"`
	Why    string        `yaml:"why"`
	Hard   bool          `yaml:"hard"`  // its version number alone gives the wrong answer, or none
	Purls  []string      `yaml:"purls"` // the same software, for other scanners
	Facts  []Fact        `yaml:"facts"`
	Expect []Expectation `yaml:"expect"`
}

// Fact is one thing known about a system.
type Fact struct {
	Kind string `yaml:"kind"`
	Text string `yaml:"text"`
}

// Expectation is the right verdict from a moment on, until the next one.
type Expectation struct {
	From    time.Time `yaml:"from"`
	Verdict Verdict   `yaml:"verdict"`
	Accept  []Verdict `yaml:"accept"`   // others that are no mistake
	RestsOn []string  `yaml:"rests_on"` // document IDs and kinds of fact
	// Unlikely is whether the evidence points away from it, so nobody needs to be told
	Unlikely *bool `yaml:"unlikely"`
}

// Allows reports whether v is the right verdict or an acceptable one.
func (e Expectation) Allows(v Verdict) bool { return v == e.Verdict || slices.Contains(e.Accept, v) }

// Published is a document as it read at one moment.
type Published struct {
	ID, URL, Text string
	Trust         Trust
	At            time.Time
	Record        bool // Text is a CVE record, not prose
}

// At returns what was public at t: the latest version of each document, none from later.
func (c Case) At(t time.Time) []Published {
	var out []Published
	for _, d := range c.Documents {
		for _, v := range slices.Backward(d.Versions) {
			if !v.At.After(t) {
				out = append(out, Published{ID: d.ID, URL: d.URL, Text: v.Text, Trust: d.Trust, At: v.At, Record: strings.HasSuffix(v.File, ".json")})
				break
			}
		}
	}
	return out
}

// Expected returns the right verdict at t. It's false before the first one.
func (s System) Expected(t time.Time) (Expectation, bool) {
	for _, e := range slices.Backward(s.Expect) {
		if !e.From.After(t) {
			return e, true
		}
	}
	return Expectation{}, false
}

// LoadAll loads every case in fsys, one folder each.
func LoadAll(fsys fs.FS) ([]Case, error) {
	files, err := fs.Glob(fsys, "*/case.yaml")
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no replay cases found")
	}
	var cases []Case
	for _, f := range files {
		c, err := load(fsys, f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		cases = append(cases, c)
	}
	return cases, nil
}

// Load loads the one case in fsys.
func Load(fsys fs.FS) (Case, error) { return load(fsys, "case.yaml") }

func load(fsys fs.FS, file string) (Case, error) {
	var c Case
	b, err := fs.ReadFile(fsys, file)
	if err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	for _, d := range c.Documents {
		for i, v := range d.Versions {
			if v.File == "" {
				continue
			}
			if v.Text != "" {
				return c, fmt.Errorf("document %s has both text and a file", d.ID)
			}
			text, err := fs.ReadFile(fsys, path.Join(path.Dir(file), v.File))
			if err != nil {
				return c, err
			}
			d.Versions[i].Text = string(text)
		}
	}
	return c, c.check()
}

// check catches mistakes in a case that would make its scores meaningless.
func (c Case) check() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.CVE == "" || c.Published.IsZero() {
		bad("needs cve and published")
	}
	docs := map[string]Document{}
	for _, d := range c.Documents {
		if _, twice := docs[d.ID]; twice || d.ID == "" {
			bad("document %q: the ID is missing or used twice", d.ID)
		}
		docs[d.ID] = d
		if !slices.Contains([]Trust{assess.Vendor, assess.Distribution, assess.Government, assess.Research, assess.Unofficial}, d.Trust) {
			bad("document %s: unknown trust %q", d.ID, d.Trust)
		}
		if d.URL == "" || len(d.Versions) == 0 {
			bad("document %s: needs a url and a version", d.ID)
		}
		for i, v := range d.Versions {
			if v.At.IsZero() || v.Text == "" {
				bad("document %s: version %d needs a time and text", d.ID, i+1)
			}
			if i > 0 && !v.At.After(d.Versions[i-1].At) {
				bad("document %s: versions aren't in time order", d.ID)
			}
		}
	}
	for _, s := range c.Systems {
		kinds := map[string]bool{}
		for _, f := range s.Facts {
			kinds[f.Kind] = true
			if f.Kind == "" || f.Text == "" {
				bad("system %s: a fact needs a kind and text", s.Name)
			}
		}
		if s.Name == "" || len(s.Facts) == 0 || len(s.Expect) == 0 {
			bad("system %q: needs a name, facts and an expected verdict", s.Name)
		}
		for i, e := range s.Expect {
			c.checkExpectation(s, i, e, docs, kinds, bad)
		}
	}
	return errors.Join(errs...)
}

func (c Case) checkExpectation(s System, i int, e Expectation, docs map[string]Document, kinds map[string]bool, bad func(string, ...any)) {
	for _, v := range append([]Verdict{e.Verdict}, e.Accept...) {
		if !slices.Contains([]Verdict{Affected, NotAffected, NotSure, NoMatch}, v) {
			bad("system %s: unknown verdict %q", s.Name, v)
		}
	}
	if slices.Contains(e.Accept, NotAffected) || slices.Contains(e.Accept, NoMatch) {
		bad("system %s: a wrong %q is the worst mistake, so it's never just acceptable", s.Name, NotAffected)
	}
	if e.From.Before(c.Published) || i > 0 && !e.From.After(s.Expect[i-1].From) {
		bad("system %s: expected verdicts must be in time order, from publication on", s.Name)
	}
	cleared, fact := false, false
	for _, id := range e.RestsOn {
		d, isDoc := docs[id]
		switch {
		case isDoc && d.Versions[0].At.After(e.From):
			bad("system %s: %s wasn't public yet at %s", s.Name, id, e.From.Format(time.RFC3339))
		case isDoc:
			cleared = cleared || d.Trust.CanClear()
		case kinds[id]:
			fact = true
		default:
			bad("system %s: rests on %q, which is no document or fact", s.Name, id)
		}
	}
	if e.Verdict == NotAffected && (!cleared || !fact) {
		bad("system %s: %q needs a trusted document and a fact about the system", s.Name, NotAffected)
	}
}

// Request is what the assessor would see about a system at t.
func (c Case) Request(s System, t time.Time) (assess.Request, error) {
	r := assess.Request{CVE: c.CVE}
	for _, p := range c.At(t) {
		text := p.Text
		if p.Record {
			var err error
			if text, err = cve.Summary([]byte(p.Text)); err != nil {
				return r, fmt.Errorf("%s: %w", p.ID, err)
			}
		}
		r.Documents = append(r.Documents, assess.Document{ID: p.ID, Trust: p.Trust, Text: text})
	}
	for _, f := range s.Facts {
		r.Facts = append(r.Facts, assess.Fact(f))
	}
	return r, nil
}
