// Package triage takes one CVE from its number to a verdict for each system: it collects,
// matches, investigates and assesses.
package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	Searcher assess.Model // may search the web, to suggest sources
	Names    Names
	Parallel int
	Say      func(format string, a ...any) // progress, for a person waiting
	Gate     *Gate                         // what every Claude call goes through
	Tidy     func(time.Time) error         // forgets old downloads
	Projects []match.Project               // on GitHub, whose advisories are followed
	Settings *Settings                     // reads settings without asking anyone. Nil when a person decides
	// Told gives a setting of a container in a cluster that somebody read with their own access. It says
	// no when nobody has. Collectors can't read those
	Told func(ctx context.Context, f Found, what collect.Setting) (assess.Fact, bool)
	Only []string // the systems to explain a CVE for, by name. All when it's empty
}

// Sources are the public ones. They're asked by CVE number and never learn what's here.
type Sources interface {
	Number(ctx context.Context, id string) (string, error)
	Record(ctx context.Context, id string) (cve.Record, error)
	Build(ctx context.Context, id string) (investigate.CaseFile, error)
	Research(ctx context.Context, c *investigate.CaseFile) error
	Lists(ctx context.Context, r cve.Record) ([]string, []match.Library, error)
	// Linked gives the followed projects' own advisories about a CVE.
	Linked(ctx context.Context, id string) ([]investigate.Notice, error)
	News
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
	Link      string         `json:"link,omitempty"` // to an advisory, as those are hard to find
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
	// Unlikely means that the evidence points away from it, such as by the part with the fault
	// not being installed.
	Unlikely bool       `json:"unlikely,omitempty"`
	Evidence []Evidence `json:"evidence"`
	Check    string     `json:"check,omitempty"` // what would settle it
	// Installed is what the verdict is about, to check it once the answer is known.
	Installed Installed `json:"installed,omitzero"`
	// Like is the system that was assessed in place of this one, which has the same software.
	Like string `json:"like,omitempty"`
	Link string `json:"link,omitempty"` // to the advisory it's about
	// Settled means that code decided, from the distribution's own words.
	Settled bool `json:"settled_by_code,omitempty"`
	// Read are the settings that a server read for it.
	Read []Read `json:"read,omitempty"`

	group *group
}

// Installed is the software on a system at the time.
type Installed struct {
	OS       string    `json:"os"`
	Packages []Package `json:"packages"`
}

// Package is one of them.
type Package struct {
	Type          string `json:"type"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Packager      string `json:"packager,omitempty"`
}

func installed(os string, packages []collect.Package) Installed {
	i := Installed{OS: os}
	for _, p := range packages {
		i.Packages = append(i.Packages, Package{p.Type, p.Name, p.Version, p.Source, p.SourceVersion, p.Packager})
	}
	return i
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
	return v.Verdict == assess.Affected || v.Verdict == assess.NotSure && !v.Unlikely
}

// group is systems with the same facts. They share one verdict.
type group struct {
	systems []Found
	facts   [][]assess.Fact // for each system
	reach   int
	hits    []collect.Package
	project string // whose software it is, if that's a project that published the advisory
	request assess.Request
	checked map[string]bool
	read    []Read // the settings that were asked for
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
	r := Report{CVE: id, Link: link(record), Title: title(record), Published: day(record.CVEMetadata.DatePublished), Kernel: match.IsKernel(record)}

	if match.IsWindows(record) {
		r.Gaps = append(r.Gaps, "this is about Windows, which smm can't check, so it says nothing about any Windows machines that you have")
	}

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
	if len(e.Only) > 0 {
		found = slices.DeleteFunc(found, func(f Found) bool { return !slices.Contains(e.Only, f.Name) })
		if len(found) < len(e.Only) {
			return r, fmt.Errorf("%s isn't there any more or has another name now", missing(e.Only, found))
		}
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}

	book, err := e.learn(ctx, found, &r.Gaps)
	if err != nil {
		return r, err
	}
	sources, libraries, err := e.Sources.Lists(ctx, record)
	if err != nil {
		r.Gaps = append(r.Gaps, "the lists of which packages it's in couldn't all be read: "+err.Error())
	}
	// Nothing is dropped for looking fixed: somebody asked about this one, so they get to see why
	ix := index(found, book)
	linked, err := e.Sources.Linked(ctx, id)
	if err != nil {
		r.Gaps = append(r.Gaps, "the advisories of the projects you follow couldn't all be read: "+err.Error())
	}
	hits := perSystem(len(found), e.hits(ix, record, sources, libraries, linked))
	e.judge(ctx, &r, record, c, func() investigate.CaseFile {
		e.Say("searching the web")
		return <-searched
	}, found, hits, key, false)
	if err := ctx.Err(); err != nil {
		return r, err
	}
	return r, nil
}

// judge gives a verdict for every system. search gives the case file with what the web says,
// and is only called for what code couldn't settle. Systems for which key gives the same share
// one verdict. With once, so do all that have the same software: see assessOnce.
func (e Engine) judge(ctx context.Context, r *Report, record cve.Record, c investigate.CaseFile, search func() investigate.CaseFile, found []Found, hits [][]collect.Package, key func([]assess.Fact) string, once bool) {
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
			g := byFacts[k]
			if g == nil {
				g = &group{checked: map[string]bool{}, reach: -1, project: e.project(record, f)}
				byFacts[k] = g
				groups = append(groups, g)
			}
			g.systems = append(g.systems, f)
			g.facts = append(g.facts, facts)
			// the one that's easiest to reach speaks for them all
			if n := reach(facts); n > g.reach {
				last := len(g.systems) - 1
				g.systems[0], g.systems[last] = g.systems[last], g.systems[0]
				g.facts[0], g.facts[last] = g.facts[last], g.facts[0]
				g.reach, g.hits = n, hits[i]
			}
		}
	}
	if len(groups) > 0 {
		c = search()
		for _, g := range groups {
			g.request = assess.Request{CVE: r.CVE, Documents: c.Documents(g.systems[0].OS, g.hits), Facts: g.facts[0]}
		}
		e.Say("assessing %s", count(len(groups), "different system"))
	}
	r.Exploit, r.Gaps = c.Exploit, append(r.Gaps, c.Gaps...)
	for _, s := range c.Signs {
		r.Signs = append(r.Signs, Evidence{From: s.From.Name + ", " + s.From.Date, Text: s.Text, URL: s.From.URL})
	}
	verdicts := e.assess
	if once {
		verdicts = e.assessOnce
	}
	for _, v := range verdicts(ctx, groups, c.Exploit, r) {
		r.Verdicts = join(r.Verdicts, v)
	}
	r.sort()
}

// onlyPrivate reports whether every way into every system is from a private network.
func onlyPrivate(all [][]assess.Fact) bool {
	private := false
	for _, facts := range all {
		for _, f := range facts {
			switch {
			case f.Kind != "exposure":
			case strings.Contains(f.Text, collect.FromItsNetwork), strings.Contains(f.Text, "LoadBalancer") && strings.HasSuffix(f.Text, "at a private address"):
				private = true
			case reach([]assess.Fact{f}) > 0:
				return false
			}
		}
	}
	return private
}

// reach counts the ways into a system. One from the internet counts for more.
func reach(facts []assess.Fact) int {
	n := 0
	for _, f := range facts {
		if f.Kind == "exposure" && (strings.Contains(f.Text, "routes into") || strings.Contains(f.Text, "LoadBalancer") || strings.Contains(f.Text, "listens on") || strings.Contains(f.Text, "is open on")) {
			n++
			if strings.Contains(f.Text, collect.FromTheInternet) || strings.Contains(f.Text, "at a public address") {
				n += 10
			}
		}
	}
	return n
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

// learn makes sure that every package's other names are known.
func (e Engine) learn(ctx context.Context, found []Found, gaps *[]string) (match.Book, error) {
	systems := inventories(found)
	book, err := e.Names.Load()
	if err != nil {
		return nil, err
	}
	unknown := book.Unknown(systems)
	if len(unknown) == 0 {
		return book, nil
	}
	e.Say("learning what %s might be called. This is only done once", count(len(unknown), "new package"))
	err = book.Learn(ctx, e.Model, unknown, 50, max(1, e.Parallel))
	if saveErr := e.Names.Save(book); saveErr != nil {
		return nil, saveErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		*gaps = append(*gaps, fmt.Sprintf("the other names of %s aren't known, so something may have been missed: %v", count(len(book.Unknown(systems)), "package"), err))
	}
	return book, nil
}

func inventories(found []Found) []collect.Inventory {
	out := make([]collect.Inventory, len(found))
	for i, f := range found {
		out[i] = f.Inventory
	}
	return out
}

func index(found []Found, book match.Book) *match.Index {
	return match.NewIndex(inventories(found), book)
}

// project gives the name of the followed project that published an advisory, if a system runs
// its program.
func (e Engine) project(r cve.Record, f Found) string {
	repo := r.Repo()
	for _, p := range e.Projects {
		if repo != "" && strings.EqualFold(p.Repo, repo) && p.Has(f.Inventory) {
			_, name, _ := strings.Cut(p.Repo, "/")
			return strings.ToLower(name)
		}
	}
	return ""
}

// hits gives what a record is about here.
func (e Engine) hits(ix *match.Index, r cve.Record, sources []string, libraries []match.Library, linked []investigate.Notice) []match.Hit {
	if cve.IsAdvisory(r.CVEMetadata.CVEID) {
		return ix.Advised(r, e.Projects)
	}
	out := append(ix.Match(r), ix.Listed(sources, libraries)...)
	for _, l := range linked { // a project knows what its CVE is about, whatever the record calls it
		for _, p := range e.Projects {
			if strings.EqualFold(p.Repo, l.Repo) {
				out = append(out, ix.Follow(p, l.Record)...)
			}
		}
	}
	return out
}

// perSystem sorts hits by system, each package once.
func perSystem(systems int, hits []match.Hit) [][]collect.Package {
	out := make([][]collect.Package, systems)
	for _, h := range hits {
		if !slices.ContainsFunc(out[h.System], func(p collect.Package) bool { return same(p, *h.Package) }) {
			out[h.System] = append(out[h.System], *h.Package)
		}
	}
	return out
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
		if says.Refused != "" {
			return &Verdict{Systems: []string{f.Name}, Verdict: assess.NotAffected, Packages: []string{name}, Settled: true,
				Reason: fmt.Sprintf("%s has the fault, in %s, but the kernel refuses to load it (%s). It would be affected if it were started without that setting.",
					name, says.Refused, strings.Join(f.Kernel.Refused, ", ")),
				Evidence: []Evidence{{From: "kernel", Text: "refuses to load " + strings.Join(f.Kernel.Refused, ", ")}}}, nil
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
	for _, p := range e.Projects {
		if strings.EqualFold(p.Repo, record.Repo()) && p.Fixed(record, f.Inventory) {
			return &Verdict{Systems: []string{f.Name}, Verdict: assess.NotAffected, Packages: named(hits), Settled: true,
				Reason:   "This version has every fix that " + p.Repo + " lists for it.",
				Evidence: []Evidence{{From: p.Repo + "'s advisory", Text: strings.Join(fixedIn(record), ", "), URL: link(record)}}}, nil
		}
	}
	if a, ok := c.Settle(f.OS, hits); ok {
		return &Verdict{Systems: []string{f.Name}, Verdict: a.Verdict, Packages: named(hits), Reason: a.Reason, Settled: true}, nil
	}
	facts := f.Facts(func(p collect.Package) bool {
		return slices.ContainsFunc(hits, func(h collect.Package) bool { return same(h, p) })
	})
	if only := e.onlyLibrary(record, f, hits); only != "" && len(facts) > 0 {
		facts = append(facts, assess.Fact{Kind: assess.RelatedPackages, Text: only})
	}
	return nil, facts
}

const (
	notHere       = "It isn't installed here"
	onlyAsLibrary = "Only its code as a library is"
)

// fixedIn gives the versions that an advisory lists a fix in.
func fixedIn(r cve.Record) []string {
	var out []string
	for _, a := range r.Containers.CNA.Affected {
		for _, v := range a.Versions {
			fix := v.LessThan
			if v.Status == "unaffected" {
				fix = v.Version
			}
			if fix != "" && !slices.Contains(out, fix) {
				out = append(out, fix)
			}
		}
	}
	return out
}

// onlyLibrary says that a followed project's program isn't here, when all there is of it is a
// library in somebody else's. Prometheus has Alertmanager's code in it, but not its server.
func (e Engine) onlyLibrary(r cve.Record, f Found, hits []collect.Package) string {
	repo := r.Repo()
	for _, p := range e.Projects {
		if repo != "" && strings.EqualFold(p.Repo, repo) && len(p.Names) > 0 && !p.Has(f.Inventory) {
			names := map[string]bool{}
			for _, h := range hits {
				names[h.Name] = true
			}
			return fmt.Sprintf("%s publishes a program. "+notHere+". "+onlyAsLibrary+", built into another project's program: %s", p.Repo, strings.Join(slices.Sorted(maps.Keys(names)), ", "))
		}
	}
	return ""
}

const notAssessed = "it has the software, but wasn't assessed: "

func (e Engine) assess(ctx context.Context, groups []*group, exploit assess.Exploit, r *Report) []Verdict {
	out := make([][]Verdict, len(groups))
	var mu sync.Mutex
	failed := func(g *group, err error) {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range g.systems {
			r.Unseen = append(r.Unseen, Unseen{s.Name, notAssessed + err.Error()})
		}
	}
	var wg sync.WaitGroup
	for i, g := range groups {
		wg.Go(func() { out[i] = e.assessGroup(ctx, g, exploit, failed) }) // the gate decides how many go at once
	}
	wg.Wait()
	return slices.Concat(out...)
}

func (e Engine) assessGroup(ctx context.Context, g *group, exploit assess.Exploit, failed func(*group, error)) []Verdict {
	v, err := e.decide(ctx, g, exploit)
	if err != nil {
		failed(g, err)
		return nil
	}
	parts := g.apart()
	if len(parts) == 1 || !v.personal(g.facts[0]) {
		return e.settle(ctx, v, exploit, failed)
	}
	// It's safe for a reason of its own, such as a setting. That says nothing about the rest.
	parts[0].request, parts[0].checked = g.request, g.checked
	v.group, v.Systems = parts[0], names(parts[0].systems)
	out := []Verdict{v}
	for _, p := range parts[1:] {
		p.request.Facts = p.facts[0]
		out = append(out, e.assessGroup(ctx, p, exploit, failed)...)
	}
	return out
}

// assessOnce is for a check, where one fault in curl can be in fifty containers of a dozen
// versions. Those past the fix are settled by now, so one upgrade does for the rest and they
// don't need an opinion each. The one that's easiest to reach is assessed. If it's affected
// or that isn't sure, the others are taken to be the same. "Not affected" is never passed on,
// so then the next one is assessed.
func (e Engine) assessOnce(ctx context.Context, groups []*group, exploit assess.Exploit, r *Report) []Verdict {
	var order []string
	same := map[string][]*group{}
	for _, g := range groups {
		software := "Linux"
		if len(g.hits) > 0 {
			software = g.hits[0].Type + " " + cmp.Or(g.hits[0].Source, g.hits[0].Name)
		}
		if g.project != "" { // Harbor is eight images and one upgrade
			software = "project " + g.project
		}
		if same[software] == nil {
			order = append(order, software)
		}
		same[software] = append(same[software], g)
	}
	out := make([][]Verdict, len(order))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, software := range order {
		wg.Go(func() {
			all := same[software]
			slices.SortStableFunc(all, func(a, b *group) int { return b.reach - a.reach })
			for len(all) > 0 {
				g := all[0]
				all = all[1:]
				var mine Report
				got := e.assess(ctx, []*group{g}, exploit, &mine)
				mu.Lock()
				r.Unseen = append(r.Unseen, mine.Unseen...)
				mu.Unlock()
				out[i] = append(out[i], got...)
				all = slices.DeleteFunc(all, func(other *group) bool {
					for _, v := range got {
						if v.holdsFor(g, other) {
							out[i] = append(out[i], v.passedOn(other, exploit))
							return true
						}
					}
					return false
				})
			}
		})
	}
	wg.Wait()
	return slices.Concat(out...)
}

// holdsFor reports whether a verdict is also true of systems with other versions.
func (v Verdict) holdsFor(g, other *group) bool {
	switch {
	case len(v.Read) > 0:
		return false // each machine has settings of its own
	case v.Unlikely:
		// the same packages are there, so the same one isn't. An option that's off here may be on there
		return !v.personal(g.facts[0]) && parts(g) == parts(other)
	case v.Verdict == assess.Unrelated:
		return !v.personal(g.facts[0]) // it's about other software, whatever the version
	}
	return v.Verdict == assess.Affected || v.Verdict == assess.NotSure
}

// parts names what's installed of the software, without versions.
func parts(g *group) string {
	var out []string
	for _, f := range g.facts[0] {
		if f.Kind != assess.RelatedPackages {
			continue
		}
		if strings.Contains(f.Text, onlyAsLibrary) {
			return f.Text
		}
		m := relatedList.FindStringSubmatch(f.Text)
		if m == nil {
			continue
		}
		for _, p := range strings.Split(m[1], ", ") {
			name, _, _ := strings.Cut(p, " ")
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return fmt.Sprintf("%p", g) // without the list nobody knows, so it's like no other
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

var relatedList = regexp.MustCompile(`(?:in their name|source package \S+): (.+?)\. (?:Snaps|There are|Programs)`)

// passedOn is the verdict for other systems with the same software.
func (v Verdict) passedOn(g *group, exploit assess.Exploit) Verdict {
	like := v.Systems[0]
	v.Systems, v.group, v.Like, v.Check, v.Evidence = names(g.systems), g, like, "", nil
	v.Packages = named(g.hits)
	v.Reason = fmt.Sprintf("It has the same software as %s, where the answer was: %s", like, v.Reason)
	if exploited := exploit == assess.Likely || exploit == assess.Confirmed; v.Urgency == assess.Urgent && g.reach == 0 && !exploited {
		v.Urgency = assess.Soon // the first was urgent because attackers can get to it
	}
	return v
}

// apart splits a group by every fact. The first part has the one that was assessed.
func (g *group) apart() []*group {
	var out []*group
	byFacts := map[string]*group{}
	for i, s := range g.systems {
		k := key(g.facts[i])
		p := byFacts[k]
		if p == nil {
			p = &group{hits: g.hits, checked: map[string]bool{}, read: g.read, request: assess.Request{CVE: g.request.CVE, Documents: g.request.Documents}}
			byFacts[k] = p
			out = append(out, p)
		}
		p.systems, p.facts = append(p.systems, s), append(p.facts, g.facts[i])
	}
	return out
}

// shared are the kinds of fact that systems with the same packages have in common.
var shared = []string{"package", "kernel", "os", assess.RelatedPackages}

// personal reports whether an all-clear rests on more than the packages.
func (v Verdict) personal(facts []assess.Fact) bool {
	if v.Verdict != assess.NotAffected && v.Verdict != assess.Unrelated && !v.Unlikely {
		return false
	}
	return slices.ContainsFunc(v.Evidence, func(e Evidence) bool {
		if v.Unlikely && e.About != "present" && e.About != "used" {
			return false // who can reach it has nothing to do with it
		}
		return !slices.Contains(shared, e.From) && slices.ContainsFunc(facts, func(f assess.Fact) bool { return f.Kind == e.From })
	})
}

var packageCount = regexp.MustCompile(`Of the \d+ packages`)

// packageKey is the same for systems with the same packages, whoever can reach them.
func packageKey(facts []assess.Fact) string {
	return key(slices.DeleteFunc(slices.Clone(facts), func(f assess.Fact) bool {
		return f.Kind != "package" && f.Kind != "kernel" && f.Kind != assess.RelatedPackages
	}))
}

func names(found []Found) []string {
	var out []string
	for _, f := range found {
		out = append(out, f.Name)
	}
	return out
}

// maxLooks is how many facts are added before "inconclusive" stands.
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
	if !ok || v.group == nil || !v.group.systems[0].Machine.HasSettings() && !slices.ContainsFunc(v.group.systems, Found.inCluster) || v.group.checked[v.Check] || v.group.hasRead(v.Check) {
		return collect.Setting{}, false
	}
	s, err := collect.ParseSetting(name)
	return s, err == nil
}

// inCluster reports whether it's a container in a cluster, whose settings only somebody's own access
// can read.
func (f Found) inCluster() bool {
	_, _, ok := collect.ContainerIn(f.Name)
	return ok && f.Machine == nil
}

func missing(want []string, found []Found) string {
	have := names(found)
	return strings.Join(slices.DeleteFunc(slices.Clone(want), func(n string) bool { return slices.Contains(have, n) }), " and ")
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

// Look reads that setting on every system the verdict covers and assesses again. Systems with
// different settings get verdicts of their own.
func (e Engine) Look(ctx context.Context, v Verdict, exploit assess.Exploit) ([]Verdict, error) {
	if _, ok := v.CanLook(); !ok {
		return nil, errors.New("there's nothing smm can look at")
	}
	e.Settings = &Settings{only: v.Check}
	var mu sync.Mutex
	var failed error
	after := e.settle(ctx, v, exploit, func(_ *group, err error) {
		mu.Lock()
		defer mu.Unlock()
		failed = err
	})
	if failed != nil {
		return nil, failed
	}
	if len(after) == 1 && len(after[0].Read) > 0 {
		if last := after[0].Read[len(after[0].Read)-1]; last.Error != "" {
			return nil, errors.New(last.Error)
		}
	}
	return after, nil
}

// restsOnLibrary reports whether an answer isn't sure because a project's program isn't here,
// only its code in another one.
func restsOnLibrary(a assess.Assessment) bool {
	return a.Verdict == assess.NotSure && slices.ContainsFunc(a.Answers, func(an assess.Answer) bool {
		return an.Answer != "yes" && (an.Question == "present" || an.Question == "used") && slices.ContainsFunc(an.Quotes, func(q assess.Quote) bool {
			return q.From == assess.RelatedPackages && (strings.Contains(q.Text, onlyAsLibrary) || strings.Contains(q.Text, notHere))
		})
	})
}

func (g *group) verdict(a assess.Assessment, exploit assess.Exploit) Verdict {
	a.Unlikely = a.Unlikely || restsOnLibrary(a)
	urgency := a.Urgency(exploit)
	if exploited := exploit == assess.Likely || exploit == assess.Confirmed; urgency == assess.Urgent && !exploited && onlyPrivate(g.facts) {
		urgency = assess.Soon // nobody gets woken for what only the network at home can reach
	}
	v := Verdict{Verdict: a.Verdict, Urgency: urgency, Gains: a.Gains, Reason: a.Reason, Fix: a.Fix, Unlikely: a.Unlikely, Read: g.read, group: g}
	v.Systems = names(g.systems)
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
	return packageCount.ReplaceAllString(ownImage.ReplaceAllString(string(b), ""), "")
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
func (r *Report) Replace(old Verdict, now ...Verdict) {
	if i := slices.IndexFunc(r.Verdicts, func(v Verdict) bool { return old.group != nil && v.group == old.group }); i >= 0 {
		r.Verdicts = slices.Replace(r.Verdicts, i, i+1, now...)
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

// link leads to an advisory. A CVE is easy to find by its number.
func link(r cve.Record) string {
	if refs := r.Containers.CNA.References; cve.IsAdvisory(r.CVEMetadata.CVEID) && len(refs) > 0 {
		return refs[0].URL
	}
	return ""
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
	if stem, ok := strings.CutSuffix(what, "y"); ok {
		what = stem + "ie"
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func first(all []string) string {
	if len(all) == 0 {
		return ""
	}
	return all[0]
}
