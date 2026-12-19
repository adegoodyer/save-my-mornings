// Package triage takes one CVE from its number to a verdict for each system: it collects,
// matches, investigates and assesses.
package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// Engine does the work. Its parts can be replaced in tests.
type Engine struct {
	Sources  Sources
	Reader   Reader
	Model    assess.Model // weighs the evidence, with no tools
	Names    Names
	Parallel int
	Say      func(format string, a ...any) // progress, for a person waiting
}

// Sources are the public ones. They're asked by CVE number and never learn what's here.
type Sources interface {
	Number(ctx context.Context, id string) (string, error)
	Record(ctx context.Context, id string) (cve.Record, error)
	Build(ctx context.Context, id string) (investigate.CaseFile, error)
	Research(ctx context.Context, c *investigate.CaseFile) error
	Lists(ctx context.Context, r cve.Record) ([]string, []match.Library, error)
}

// Reader reads what a system runs.
type Reader interface {
	Read(ctx context.Context, s config.System) ([]Found, []string, error)
	Setting(ctx context.Context, s config.System, what collect.Setting) (assess.Fact, error)
}

// Found is one system that was read. A cluster has many.
type Found struct {
	From config.System
	collect.Inventory
	Machine *collect.Machine // for the fixed checks
}

// Names keeps what packages are called.
type Names interface {
	Load() (match.Book, error)
	Save(match.Book) error
}

// Report is the answer to "does this affect me?"
type Report struct {
	CVE       string         `json:"cve"`
	Title     string         `json:"title"`
	Published string         `json:"published"`
	Exploit   assess.Exploit `json:"exploit"`
	Signs     []Evidence     `json:"exploit_signs"`
	Verdicts  []Verdict      `json:"verdicts"`
	// NotInstalled are systems whose packages could be read and don't include it.
	NotInstalled []string `json:"not_installed"`
	// Kernel means that it's about Linux itself, so containers are covered by their nodes.
	Kernel bool `json:"linux_kernel"`
	// Unseen are systems that couldn't be read or not well enough to say it isn't there.
	Unseen []Unseen `json:"unseen"`
	Gaps   []string `json:"gaps"`
	Total  int      `json:"systems"`
}

// Unseen is a system that there's no answer for.
type Unseen struct {
	System string `json:"system"`
	Why    string `json:"why"`
}

// Verdict is for one system or several with the same facts.
type Verdict struct {
	Systems  []string       `json:"systems"`
	Verdict  assess.Verdict `json:"verdict"`
	Urgency  assess.Urgency `json:"urgency"`
	Gains    string         `json:"attacker_gains,omitempty"`
	Packages []string       `json:"packages"`
	Reason   string         `json:"reason"`
	Fix      string         `json:"fix,omitempty"`
	// PartMissing means that the part with the fault doesn't seem to be installed.
	PartMissing bool       `json:"part_missing,omitempty"`
	Evidence    []Evidence `json:"evidence"`
	Check       string     `json:"check,omitempty"` // what would settle it
	// Settled means that code decided, from the distribution's own words.
	Settled bool `json:"settled_by_code,omitempty"`

	group *group
}

// Evidence is what somebody said.
type Evidence struct {
	About string `json:"about,omitempty"`
	From  string `json:"from"`
	Text  string `json:"text"`
	URL   string `json:"url,omitempty"`
}

// NeedsYou reports whether a person has something to do or decide.
func (v Verdict) NeedsYou() bool {
	return v.Verdict == assess.Affected || v.Verdict == assess.NotSure && !v.PartMissing
}

// group is systems with the same facts. They share one verdict.
type group struct {
	systems []Found
	hits    []collect.Package
	request assess.Request
	checked map[string]bool
}

// Explain checks one CVE on every system.
func (e Engine) Explain(ctx context.Context, id string, systems []config.System) (Report, error) {
	id, err := e.Sources.Number(ctx, id)
	if err != nil {
		return Report{}, err
	}
	record, err := e.Sources.Record(ctx, id)
	if err != nil && record.CVEMetadata.CVEID == "" {
		// the record is what everything rests on and building says why there's none
		if _, why := e.Sources.Build(ctx, id); why != nil {
			err = why
		}
		return Report{}, err
	} else if err != nil {
		return Report{}, fmt.Errorf("%s: %w", id, err)
	}
	r := Report{CVE: id, Title: title(record), Published: day(record.CVEMetadata.DatePublished), Kernel: match.IsKernel(record)}

	// Reading the systems and the web both take a while, so they go side by side. Nothing
	// about one reaches the other.
	e.Say("reading %s and what's known about %s", count(len(systems), "system"), id)
	searching, stop := context.WithCancel(ctx)
	defer stop()
	built, searched := make(chan error, 1), make(chan investigate.CaseFile, 1)
	var c investigate.CaseFile
	go func() {
		var err error
		c, err = e.Sources.Build(ctx, id)
		more := c
		more.Items, more.Signs, more.Gaps = slices.Clone(c.Items), slices.Clone(c.Signs), slices.Clone(c.Gaps)
		built <- err
		if err == nil {
			_ = e.Sources.Research(searching, &more) // a failure is one of its gaps
		}
		searched <- more
	}()
	found := e.read(ctx, systems, &r)
	if err := <-built; err != nil {
		return r, err
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}

	hits, err := e.match(ctx, record, found, &r)
	if err != nil {
		return r, err
	}
	var groups []*group
	byFacts := map[string]*group{}
	for i, f := range found {
		v, facts := e.look(record, c, f, hits[i])
		switch {
		case v != nil:
			r.Verdicts = join(r.Verdicts, *v)
		case facts == nil && match.IsKernel(record):
			r.NotInstalled = append(r.NotInstalled, f.Name) // a container or a repo has no kernel of its own
		case facts == nil && blind(f.Inventory):
			r.Unseen = append(r.Unseen, Unseen{f.Name, cmp.Or(first(f.Gaps), "its packages couldn't be read")})
		case facts == nil:
			r.NotInstalled = append(r.NotInstalled, f.Name)
		default:
			k := key(facts)
			if byFacts[k] == nil {
				byFacts[k] = &group{hits: hits[i], request: assess.Request{CVE: id, Facts: facts}, checked: map[string]bool{}}
				groups = append(groups, byFacts[k])
			}
			byFacts[k].systems = append(byFacts[k].systems, f)
		}
	}
	if len(groups) > 0 {
		// the search only matters for what code couldn't settle
		e.Say("searching the web")
		c = <-searched
		for _, g := range groups {
			g.request.Documents = c.Documents(g.systems[0].OS, g.hits)
		}
		e.Say("assessing %s", count(len(groups), "different system"))
	}
	r.Exploit, r.Gaps = c.Exploit, append(r.Gaps, c.Gaps...)
	for _, s := range c.Signs {
		r.Signs = append(r.Signs, Evidence{From: s.From.Name + ", " + s.From.Date, Text: s.Text, URL: s.From.URL})
	}
	for _, v := range e.assess(ctx, groups, c.Exploit, &r) {
		r.Verdicts = join(r.Verdicts, v)
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	r.sort()
	return r, nil
}

func (e Engine) read(ctx context.Context, systems []config.System, r *Report) []Found {
	out := make([][]Found, len(systems))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i, s := range systems {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			found, gaps, err := e.Reader.Read(ctx, s)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				r.Unseen = append(r.Unseen, Unseen{s.Name, strings.TrimPrefix(err.Error(), s.Name+": ")})
				return
			}
			for _, g := range gaps {
				r.Gaps = append(r.Gaps, s.Name+": "+g)
			}
			out[i] = found
		})
	}
	wg.Wait()
	found := slices.Concat(out...)
	r.Total = len(found) + len(r.Unseen)
	return found
}

// match gives the packages that the CVE names on each system. Nothing is dropped for looking
// fixed: somebody asked about this one, so they get to see why.
func (e Engine) match(ctx context.Context, record cve.Record, found []Found, r *Report) ([][]collect.Package, error) {
	systems := make([]collect.Inventory, len(found))
	for i, f := range found {
		systems[i] = f.Inventory
	}
	book, err := e.Names.Load()
	if err != nil {
		return nil, err
	}
	if unknown := book.Unknown(systems); len(unknown) > 0 {
		e.Say("learning what %s might be called. This is only done once", count(len(unknown), "new package"))
		err := book.Learn(ctx, e.Model, unknown, 50, max(1, e.Parallel))
		if saveErr := e.Names.Save(book); saveErr != nil {
			return nil, saveErr
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			r.Gaps = append(r.Gaps, fmt.Sprintf("the other names of %s aren't known, so it may have been missed: %v", count(len(book.Unknown(systems)), "package"), err))
		}
	}
	sources, libraries, err := e.Sources.Lists(ctx, record)
	if err != nil {
		r.Gaps = append(r.Gaps, "the lists of which packages it's in couldn't all be read: "+err.Error())
	}
	ix := match.NewIndex(systems, book)
	out := make([][]collect.Package, len(found))
	for _, h := range append(ix.Match(record), ix.Listed(sources, libraries)...) {
		if h.Package.Type == "kernel" && match.IsKernel(record) {
			continue // looked at by version and module
		}
		if !slices.ContainsFunc(out[h.System], func(p collect.Package) bool { return same(p, *h.Package) }) {
			out[h.System] = append(out[h.System], *h.Package)
		}
	}
	return out, nil
}

// look settles what code can and gives the facts for the rest. Both are nil when there's
// nothing to say.
func (e Engine) look(record cve.Record, c investigate.CaseFile, f Found, hits []collect.Package) (*Verdict, []assess.Fact) {
	if match.IsKernel(record) {
		if f.Kernel == nil {
			return nil, nil
		}
		says := match.OneKernel(record, *f.Kernel)
		name := "Linux " + f.Kernel.Version
		if says.Fixed {
			return &Verdict{Systems: []string{f.Name}, Verdict: assess.NotAffected, Packages: []string{name}, Settled: true,
				Reason:   fmt.Sprintf("%s has the fix or never had the fault, by the kernel's own record.", name),
				Evidence: []Evidence{{From: "CVE record", Text: record.CVEMetadata.CVEID}}}, nil
		}
		facts := f.Facts(func(p collect.Package) bool { return p.Type == "kernel" })
		if says.Fix != "" {
			facts = append(facts, assess.Fact{Kind: "kernel", Text: "the fix for this kernel's own series is in " + says.Fix})
		}
		if len(says.Uses) > 0 {
			facts = append(facts, assess.Fact{Kind: "kernel", Text: "how the kernel uses the code with the fault: " + strings.Join(says.Uses, "; ")})
		}
		return nil, facts
	}
	if len(hits) == 0 {
		return nil, nil
	}
	if a, ok := c.Settle(f.OS, hits); ok {
		return &Verdict{Systems: []string{f.Name}, Verdict: a.Verdict, Packages: named(hits), Reason: a.Reason, Settled: true}, nil
	}
	return nil, f.Facts(func(p collect.Package) bool {
		return slices.ContainsFunc(hits, func(h collect.Package) bool { return same(h, p) })
	})
}

func (e Engine) assess(ctx context.Context, groups []*group, exploit assess.Exploit, r *Report) []Verdict {
	out := make([]Verdict, len(groups))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(1, e.Parallel))
	for i, g := range groups {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			v, err := e.decide(ctx, g, exploit)
			if err != nil {
				mu.Lock()
				defer mu.Unlock()
				for _, s := range g.systems {
					r.Unseen = append(r.Unseen, Unseen{s.Name, "it has the software, but wasn't assessed: " + err.Error()})
				}
				return
			}
			out[i] = v
		})
	}
	wg.Wait()
	return slices.DeleteFunc(out, func(v Verdict) bool { return v.Verdict == "" })
}

// maxLooks is how many facts are added before "not sure" stands.
const maxLooks = 3

// decide assesses a group. What was already collected may answer the next question and then
// it's asked again with that.
func (e Engine) decide(ctx context.Context, g *group, exploit assess.Exploit) (Verdict, error) {
	for {
		a, err := assess.Assess(ctx, e.Model, g.request)
		if err != nil {
			return Verdict{}, err
		}
		if fact, ok := g.answer(a); ok && len(g.checked) <= maxLooks {
			g.request.Facts = append(slices.Clone(g.request.Facts), fact)
			continue
		}
		return g.verdict(a, exploit), nil
	}
}

// answer does one of the fixed checks on what was read from a machine.
func (g *group) answer(a assess.Assessment) (assess.Fact, bool) {
	m := g.systems[0].Machine
	what := a.NextCheck + " " + a.CheckName
	if a.Verdict != assess.NotSure || m == nil || g.checked[what] || !checkName.MatchString(a.CheckName) {
		return assess.Fact{}, false
	}
	g.checked[what] = true
	switch a.NextCheck {
	case "kernel_module":
		return m.Module(a.CheckName), true
	case "cpu_feature":
		return m.CPUFeature(a.CheckName), true
	case "process_running":
		return m.Process(a.CheckName), true
	case "listening_port":
		var port int
		if _, err := fmt.Sscanf(a.CheckName, "%d", &port); err == nil && port > 0 && port < 65536 {
			return m.Port(port), true
		}
	}
	return assess.Fact{}, false
}

var checkName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,60}$`)

// CanLook gives the setting that would settle a verdict, when smm is able to read it.
func (v Verdict) CanLook() (collect.Setting, bool) {
	name, ok := strings.CutPrefix(v.Check, "setting ")
	if !ok || v.group == nil || v.group.systems[0].Machine == nil || v.group.checked[v.Check] {
		return collect.Setting{}, false
	}
	s, err := collect.ParseSetting(name)
	return s, err == nil
}

// NeedsImage reports whether a repo doesn't say which version it installs. The image that's
// built from it does.
func (v Verdict) NeedsImage() bool {
	return v.Verdict == assess.NotSure && v.group != nil && v.group.systems[0].From.Repo != ""
}

// Swap takes out a verdict and puts in what another report says in its place.
func (r *Report) Swap(old Verdict, other Report) {
	r.Verdicts = slices.DeleteFunc(r.Verdicts, func(v Verdict) bool { return v.group != nil && v.group == old.group })
	r.Verdicts = append(r.Verdicts, other.Verdicts...)
	r.NotInstalled = append(r.NotInstalled, other.NotInstalled...)
	r.Unseen = append(r.Unseen, other.Unseen...)
	r.sort()
}

// Look reads that setting and assesses again.
func (e Engine) Look(ctx context.Context, v Verdict, exploit assess.Exploit) (Verdict, error) {
	s, ok := v.CanLook()
	if !ok {
		return v, errors.New("there's nothing smm can look at")
	}
	fact, err := e.Reader.Setting(ctx, v.group.systems[0].From, s)
	if err != nil {
		return v, err
	}
	v.group.checked[v.Check] = true
	v.group.request.Facts = append(slices.Clone(v.group.request.Facts), fact)
	return e.decide(ctx, v.group, exploit)
}

func (g *group) verdict(a assess.Assessment, exploit assess.Exploit) Verdict {
	v := Verdict{Verdict: a.Verdict, Urgency: a.Urgency(exploit), Gains: a.Gains, Reason: a.Reason, Fix: a.Fix, PartMissing: a.PartMissing, group: g}
	for _, s := range g.systems {
		v.Systems = append(v.Systems, s.Name)
	}
	for _, f := range g.request.Facts {
		if f.Kind == "package" {
			name, _, _ := strings.Cut(f.Text, " (")
			v.Packages = append(v.Packages, name)
		}
	}
	for _, an := range a.Answers {
		for _, q := range an.Quotes {
			if !slices.ContainsFunc(v.Evidence, func(e Evidence) bool { return e.From == q.From && e.Text == q.Text }) {
				v.Evidence = append(v.Evidence, Evidence{About: an.Question, From: q.From, Text: q.Text})
			}
		}
	}
	if a.Verdict == assess.NotSure && a.NextCheck != "none" {
		v.Check = strings.TrimSpace(a.NextCheck + " " + a.CheckName)
	}
	return v
}

var ownImage = regexp.MustCompile(`in container image \S+`)

// key is the same for systems with the same facts. Which image they're in doesn't matter.
func key(facts []assess.Fact) string {
	b, _ := json.Marshal(facts)
	return ownImage.ReplaceAllString(string(b), "")
}

// blind reports whether a system's packages couldn't be seen, so that finding nothing says
// nothing.
func blind(i collect.Inventory) bool {
	return !slices.ContainsFunc(i.Packages, func(p collect.Package) bool { return p.Type != "container image" })
}

// join puts systems with the same settled answer on one line.
func join(all []Verdict, v Verdict) []Verdict {
	if v.Settled {
		for i, o := range all {
			if o.Settled && o.Reason == v.Reason {
				all[i].Systems = append(all[i].Systems, v.Systems...)
				return all
			}
		}
	}
	return append(all, v)
}

var order = map[assess.Verdict]int{assess.Affected: 0, assess.NotSure: 1, assess.NotAffected: 2, assess.Unrelated: 3}

func (r *Report) sort() {
	urgency := map[assess.Urgency]int{assess.Urgent: 0, assess.Soon: 1, assess.Later: 2, assess.Fine: 3}
	slices.SortStableFunc(r.Verdicts, func(a, b Verdict) int {
		return cmp.Or(order[a.Verdict]-order[b.Verdict], urgency[a.Urgency]-urgency[b.Urgency], strings.Compare(a.Systems[0], b.Systems[0]))
	})
	slices.Sort(r.NotInstalled)
	slices.SortFunc(r.Unseen, func(a, b Unseen) int { return strings.Compare(a.System, b.System) })
}

// Replace puts a new verdict where an old one was.
func (r *Report) Replace(old, v Verdict) {
	for i := range r.Verdicts {
		if r.Verdicts[i].group == old.group && old.group != nil {
			r.Verdicts[i] = v
		}
	}
	r.sort()
}

func named(packages []collect.Package) []string {
	var out []string
	for _, p := range packages {
		out = append(out, strings.TrimSpace(p.Name+" "+p.Version))
	}
	return out
}

func same(a, b collect.Package) bool {
	return a.Type == b.Type && a.Name == b.Name && a.Version == b.Version
}

func title(r cve.Record) string {
	if t := r.Containers.CNA.Title; t != "" {
		return t
	}
	text, _, _ := strings.Cut(strings.Join(strings.Fields(r.Description()), " "), ". ")
	if len(text) > 200 {
		text = strings.ToValidUTF8(text[:200], "") + "…"
	}
	return text
}

func day(s string) string {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.Format(time.DateOnly)
	}
	return s[:min(len(s), 10)]
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func first(all []string) string {
	if len(all) == 0 {
		return ""
	}
	return all[0]
}
