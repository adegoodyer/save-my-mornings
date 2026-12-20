// Package investigate builds a case file on a vulnerability from public sources. It's given
// the CVE number and nothing else, so it can't give away what you run.
package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// CaseFile is what's known about a vulnerability and who says so.
type CaseFile struct {
	CVE     string
	Built   time.Time
	Record  string // the CVE record, as text
	Fixes   []Fix
	Items   []Item
	Exploit assess.Exploit
	Signs   []Sign
	Gaps    []string // sources that couldn't be read, so that silence isn't taken for good news
}

// Item is one thing a source says.
type Item struct {
	Kind Kind
	Text string
	From Source
}

// Kind of item.
type Kind string

const (
	Advisory    Kind = "advisory"
	Statement   Kind = "statement"
	Condition   Kind = "condition"
	Workaround  Kind = "workaround"
	ExploitNote Kind = "exploit"
)

// Source is where something was published.
type Source struct {
	Name  string
	URL   string
	Date  string // of the source or of the day it was read if it gives none
	Trust assess.Trust
}

// Builder builds case files.
type Builder struct {
	Web    *Web
	Search assess.Model // may search the web and nothing else
	Read   assess.Model // has no tools, as it reads what strangers wrote
	// Projects are those on GitHub whose advisories are followed.
	Projects []match.Project
}

// Build gathers the routine parts, without Claude. It fails only if there's no CVE record:
// any other source that can't be read is a gap.
func (b Builder) Build(ctx context.Context, id string) (CaseFile, error) {
	if cve.IsAdvisory(id) {
		return b.buildAdvisory(ctx, id)
	}
	if !cve.IsNumber(id) {
		return CaseFile{}, fmt.Errorf("%q isn't a CVE number", id)
	}
	c := CaseFile{CVE: id, Built: time.Now().UTC()}
	raw, err := b.Web.Get(ctx, recordPage(id))
	if errors.Is(err, errNotFound) {
		return c, fmt.Errorf("%s isn't published. It may be reserved for something that isn't public yet, or mistyped", id)
	} else if len(raw) == 0 {
		return c, err
	}
	if err != nil {
		c.Gaps = append(c.Gaps, "the CVE record may be out of date: "+err.Error())
	}
	r, err := cve.Parse(raw)
	if err != nil {
		return c, err
	}
	c.Record = r.Summary()

	g := gather{c: &c}
	b.distributions(ctx, id, &g)
	g.from("the advisories for packages", func() ([]Fix, []Item, []Sign, error) {
		i, err := b.advisories(ctx, id, r)
		return nil, i, nil, err
	})
	g.from("the vendor's own page", func() ([]Fix, []Item, []Sign, error) {
		i, err := b.vendor(ctx, id, r)
		return nil, i, nil, err
	})
	for name, read := range b.exploitSources(r) {
		g.from(name, func() ([]Fix, []Item, []Sign, error) {
			s, err := read(ctx, id)
			return nil, nil, s, err
		})
	}
	g.Wait()
	c.finish()
	return c, nil
}

// Rulings gathers only what the distributions say.
func (b Builder) Rulings(ctx context.Context, id string) (CaseFile, error) {
	if cve.IsAdvisory(id) { // they go by CVE number
		return CaseFile{CVE: id, Built: time.Now().UTC()}, nil
	}
	if !cve.IsNumber(id) {
		return CaseFile{}, fmt.Errorf("%q isn't a CVE number", id)
	}
	c := CaseFile{CVE: id, Built: time.Now().UTC()}
	g := gather{c: &c}
	b.distributions(ctx, id, &g)
	g.Wait()
	c.finish()
	return c, nil
}

// gather reads sources side by side into a case file.
type gather struct {
	sync.WaitGroup
	mu sync.Mutex
	c  *CaseFile
}

func (g *gather) from(name string, read func() ([]Fix, []Item, []Sign, error)) {
	g.Go(func() {
		fixes, items, signs, err := read()
		g.mu.Lock()
		defer g.mu.Unlock()
		g.c.Fixes, g.c.Items, g.c.Signs = append(g.c.Fixes, fixes...), append(g.c.Items, items...), append(g.c.Signs, signs...)
		if err != nil {
			g.c.Gaps = append(g.c.Gaps, fmt.Sprintf("%s couldn't be read: %v", name, err))
		}
	})
}

func (b Builder) distributions(ctx context.Context, id string, g *gather) {
	for _, d := range []string{"debian", "alpine"} {
		g.from(distroNames[d]+"'s fixes", func() ([]Fix, []Item, []Sign, error) {
			f, err := b.osv(ctx, d, id)
			return f, nil, nil, err
		})
	}
	g.from("Wolfi's fixes", func() ([]Fix, []Item, []Sign, error) {
		f, err := b.wolfi(ctx, id)
		return f, nil, nil, err
	})
	for name, read := range map[string]func(context.Context, string) ([]Fix, []Item, error){
		"Debian's tracker": b.debian, "Ubuntu's record": b.ubuntu, "Red Hat's record": b.redHat, "SUSE's record": b.suse,
	} {
		g.from(name, func() ([]Fix, []Item, []Sign, error) {
			f, i, err := read(ctx, id)
			return f, i, nil, err
		})
	}
}

// Record gets a CVE record as it is now.
func (w *Web) Record(ctx context.Context, id string) (cve.Record, error) {
	if !cve.IsNumber(id) {
		return cve.Record{}, fmt.Errorf("%q isn't a CVE number", id)
	}
	raw, err := w.Get(ctx, recordPage(id))
	if len(raw) == 0 {
		return cve.Record{}, err
	}
	return cve.Parse(raw)
}

// Record gets the record of a CVE or of an advisory that has no number.
func (b Builder) Record(ctx context.Context, id string) (cve.Record, error) {
	if !cve.IsAdvisory(id) {
		return b.Web.Record(ctx, id)
	}
	a, err := b.Advisory(ctx, id)
	return a.Record, err
}

// Number turns a GitHub advisory's ID into its CVE number. A CVE number stays as it is and so
// does an advisory that has none.
func (b Builder) Number(ctx context.Context, id string) (string, error) {
	id = cve.Tidy(id)
	if cve.IsNumber(id) {
		return id, nil
	}
	if !cve.IsAdvisory(id) {
		return "", fmt.Errorf("%q isn't a CVE number or a GitHub advisory, such as CVE-2021-44228 or GHSA-jfh8-c2jp-5v3q", id)
	}
	// OSV answers as often as it's asked and GitHub doesn't
	raw, err := b.Web.Get(ctx, "https://api.osv.dev/v1/vulns/"+id)
	var v struct{ Aliases []string }
	if notThere(err) == nil && len(raw) > 0 && json.Unmarshal(raw, &v) == nil {
		if i := slices.IndexFunc(v.Aliases, cve.IsNumber); i >= 0 {
			return v.Aliases[i], nil
		}
	}
	a, err := b.Advisory(ctx, id)
	switch {
	case errors.Is(err, errNotFound):
		return "", fmt.Errorf("there's no public advisory %s. If it's on a project's own page, follow the project first: smm sources add <owner/project>", id)
	case err != nil:
		return "", err
	case a.CVE != "":
		return a.CVE, nil
	}
	return id, nil
}

func recordPage(id string) string {
	p := strings.Split(id, "-")
	return fmt.Sprintf("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/%s/%sxxx/%s.json", p[1], p[2][:len(p[2])-3], id)
}

// finish puts everything in order, with a date on each part.
func (c *CaseFile) finish() {
	today := c.Built.Format(time.DateOnly)
	date := func(s *Source) {
		if s.Date == "" {
			s.Date = today
		}
	}
	for i := range c.Fixes {
		date(&c.Fixes[i].From)
	}
	for i := range c.Items {
		date(&c.Items[i].From)
	}
	for i := range c.Signs {
		date(&c.Signs[i].From)
	}
	slices.SortFunc(c.Fixes, func(a, b Fix) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	slices.SortStableFunc(c.Items, func(a, b Item) int { return strings.Compare(a.From.URL, b.From.URL) })
	slices.SortStableFunc(c.Signs, func(a, b Sign) int { return strings.Compare(a.From.URL, b.From.URL) })
	slices.Sort(c.Gaps)
	c.Exploit = grade(c.Signs)
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// concerning gives the fixes for packages on a system, leaving out any that's someone
// else's build of the same software.
func (c CaseFile) concerning(os string, p collect.Package) []Fix {
	release := Release(os)
	if release == "" || foreign(p) || p.Type != "deb" && p.Type != "rpm" && p.Type != "apk" && p.Type != "kernel" { // Debian's pydantic isn't PyPI's
		return nil
	}
	var out []Fix
	for _, f := range c.Fixes {
		// "ubuntu Pro:24.04:LTS" isn't used: Ubuntu's own record covers both
		if f.Release == release && (f.Package == p.Source || f.Package == p.Name || p.Type == "kernel" && f.Package == "kernel") {
			out = append(out, f)
		}
	}
	return out
}

// Settle answers without Claude, when a distribution says that every package has the fix.
func (c CaseFile) Settle(os string, packages []collect.Package) (assess.Assessment, bool) {
	var reasons []string
	for _, p := range packages {
		fixes := c.concerning(os, p)
		if len(fixes) == 0 || !theirs(p) {
			return assess.Assessment{}, false
		}
		// one release can have more than one version of a package, each with its own fix.
		// Only a version past all of them is sure to be safe
		for _, f := range fixes {
			if f.Status != Clear && f.Status != Fixed || f.Version != "" && !has(p, f) || f.Status == Fixed && f.Version == "" {
				return assess.Assessment{}, false
			}
		}
		f := fixes[0]
		reason := fmt.Sprintf("%s says %s isn't affected in %s.", f.From.Name, f.Package, f.Release)
		if f.Status == Fixed {
			reason = fmt.Sprintf("%s fixed this in %s %s and %s is installed.", f.From.Name, f.Package, f.Version, p.Version)
		}
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	if len(reasons) == 0 {
		return assess.Assessment{}, false
	}
	return assess.Assessment{Verdict: assess.NotAffected, Claimed: assess.NotAffected, Reason: strings.Join(reasons, " ")}, true
}

// FixFor gives the version of a package in which its distribution fixed this, if it has. With
// more than one it's the newest.
func (c CaseFile) FixFor(os string, p collect.Package) string {
	fix := ""
	for _, f := range c.concerning(os, p) {
		if f.Status == Fixed && (fix == "" || Compare(p.Type, f.Version, fix) > 0) {
			fix = f.Version
		}
	}
	return fix
}

// Ruling is what a system's own distribution says about a package that's installed.
type Ruling string

const (
	NoRuling      Ruling = ""
	RuledAffected Ruling = "affected"
	RuledClear    Ruling = "not affected"
	RuledFixed    Ruling = "has the distribution's fix"
)

// Ruling is for checking verdicts afterwards, so it says nothing unless it's plain.
func (c CaseFile) Ruling(os string, p collect.Package) Ruling {
	fixes := c.concerning(os, p)
	if a, ok := c.Settle(os, []collect.Package{p}); ok && a.Verdict == assess.NotAffected {
		if slices.ContainsFunc(fixes, func(f Fix) bool { return f.Status == Fixed }) {
			return RuledFixed
		}
		return RuledClear
	}
	open := 0
	for _, f := range fixes {
		switch {
		case f.Status == Unfixed:
			open++
		case f.Status == Fixed && epoch(p.Version) == epoch(f.Version) && Compare(p.Type, p.Version, f.Version) < 0 && p.SourceVersion == "":
			open++
		}
	}
	if open > 0 && open == len(fixes) {
		return RuledAffected
	}
	return NoRuling
}

// Documents gives what the assessor needs for a system: what was published, with what its
// own distribution says about its packages. Exploit reports aren't in it, as they change how
// urgent something is and not whether it's affected.
func (c CaseFile) Documents(os string, packages []collect.Package) []assess.Document {
	docs := []assess.Document{{ID: "cve-record", Trust: assess.Vendor, Text: c.Record}}
	release := Release(os)
	distro, _, _ := strings.Cut(release, " ")

	lines, names := map[Source][]string{}, map[string]bool{}
	var order []Source
	for _, p := range packages {
		for _, f := range c.concerning(os, p) {
			line := fmt.Sprintf("%s, package %s: %s", f.Release, f.Package, f.Status)
			if f.Version != "" {
				line += map[Status]string{Fixed: " in version ", Clear: " from version "}[f.Status] + f.Version
			}
			if f.Note != "" {
				line += " (" + f.Note + ")"
			}
			if !slices.Contains(lines[f.From], line) {
				if lines[f.From] == nil {
					order = append(order, f.From)
				}
				lines[f.From] = append(lines[f.From], line)
			}
			names[f.Package] = true
		}
	}
	for _, s := range order {
		docs = append(docs, assess.Document{ID: s.Name + ", " + s.Date, Trust: s.Trust, Text: strings.Join(lines[s], "\n") +
			"\nThis is about the distribution's own packages, not anyone else's builds."})
	}
	for _, i := range c.Items {
		if i.Kind == ExploitNote {
			continue
		}
		trust := i.From.Trust
		// what one distribution says may not hold for another's packages, so it can inform a
		// verdict but not clear anything
		if trust == assess.Distribution && (len(names) == 0 || !strings.Contains(i.From.Name, shortName[distro])) {
			trust = assess.Research
		}
		docs = append(docs, assess.Document{ID: fmt.Sprintf("%s from %s, %s", i.Kind, i.From.Name, i.From.Date), Trust: trust, Text: i.Text})
	}
	return docs
}

var shortName = map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "el": "Red Hat", "sles": "SUSE", "wolfi": "Wolfi"}
