package triage

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// News is what a check needs beyond one CVE.
type News interface {
	// Changes gives every CVE record that's new or changed.
	Changes(ctx context.Context, since, now time.Time, use func(cve.Record)) error
	// Exploited gives CVEs that were lately seen in attacks, however old they are.
	Exploited(ctx context.Context, since time.Time) ([]string, error)
	// Sources gives the source packages that distributions list for each CVE.
	Sources(ctx context.Context) (map[string][]string, error)
	Libraries(ctx context.Context, r cve.Record) ([]match.Library, error)
	// Known grades an exploit by the lists alone.
	Known(ctx context.Context, r cve.Record) assess.Exploit
	Rulings(ctx context.Context, id string) (investigate.CaseFile, error)
	// Advisories gives everything that the followed projects have published and what GitHub
	// has reviewed lately, with what couldn't be read. The last check was at last.
	Advisories(ctx context.Context, since, last, now time.Time) ([]investigate.Notice, []string)
	// Standing says whether an advisory has a CVE number now or is gone.
	Standing(ctx context.Context, id string) (number string, gone bool, err error)
}

// Gone is the verdict on a system that isn't there any more.
const Gone assess.Verdict = "gone"

// Options are how a check is done.
type Options struct {
	CatchUp    time.Duration // how far back to look the first time
	Since      time.Time     // in place of that
	DailyLimit int           // Claude calls in 24 hours. 0 is no limit
	KeepRuns   time.Duration
	Now        time.Time
}

const (
	// again is how long a CVE is looked at afresh. A distribution or GitHub can take days to say
	// which packages it's in.
	again = 14 * 24 * time.Hour
	// advisories come sooner. Asking for them takes a request each
	againLibraries = 7 * 24 * time.Hour
	// longest is as far back as one check goes
	longest = 60 * 24 * time.Hour
	// revisited is how many open ones are judged again at a time when the rules have changed, so
	// that a long list doesn't take all morning
	revisited = 150
	// callsEach is about how many Claude calls that takes
	callsEach = 4
	// refreshed is how many older ones are asked about again each time, to see if there's a fix
	refreshed = 60
)

// Checked is what a check found.
type Checked struct {
	store.Run
	Changed []store.Verdict   // what's new or different
	Pending map[string]string // what matched but wasn't assessed, with why
	Dropped int
	Asked   int  // questions to Claude
	First   bool // nothing had been checked before
}

// Check finds what's new since last time and keeps a verdict on each.
func (e Engine) Check(ctx context.Context, st *store.Store, systems []config.System, o Options) (Checked, error) {
	k := &checking{Engine: e, st: st, o: o, until: o.Now}
	if err := k.window(ctx, systems); err != nil {
		return k.out, err
	}
	id, err := st.Start(ctx, o.Now, k.out.Since)
	if err != nil {
		return k.out, err
	}
	k.out.ID, k.out.Started = id, o.Now
	var asked atomic.Int64
	e.Gate.Count = func(ctx context.Context) error {
		err := st.Call(ctx, id, o.DailyLimit, time.Now())
		if err == nil {
			asked.Add(1)
		}
		return err
	}
	defer func() { e.Gate.Count = nil }()

	err = k.run(ctx, systems)
	if k.Tidy != nil {
		err = errors.Join(err, k.Tidy(o.Now))
	}
	k.out.Finished, k.out.Asked = time.Now(), int(asked.Load())
	if err != nil {
		k.out.Error = err.Error()
	}
	return k.out, errors.Join(err, st.Finish(k.out.Run), st.Tidy(context.WithoutCancel(ctx), o.Now.Add(-o.KeepRuns)))
}

type checking struct {
	Engine
	st      *store.Store
	o       Options
	until   time.Time
	reaches map[string]store.Reach // by system in the settings file
	found   []Found
	down    map[string]bool
	ix      *match.Index
	known   map[string]store.CVE
	current map[string]map[string]store.Verdict // by CVE, then system
	lists   map[string][]string                 // the packages that distributions list for each CVE
	linked  map[string][]investigate.Notice     // by CVE, what followed projects say
	theirs  map[string]bool                     // advisories by projects that are followed

	mu          sync.Mutex
	out         Checked
	unjudged    int // open ones that couldn't be judged again, with the last reason
	unjudgedWhy string
}

// window works out from when each system still has to be checked.
func (k *checking) window(ctx context.Context, systems []config.System) error {
	var err error
	if k.reaches, err = k.st.Reaches(ctx); err != nil {
		return err
	}
	k.out.First = len(k.reaches) == 0
	start := k.o.Now.Add(-k.o.CatchUp)
	if !k.o.Since.IsZero() {
		start = k.o.Since
	}
	k.out.Since = k.o.Now
	for _, s := range systems {
		r, seen := k.reaches[s.Name]
		if !seen || start.Before(r.Began) && !k.o.Since.IsZero() {
			r = store.Reach{Began: start, Until: start}
		}
		if far := k.o.Now.Add(-longest); r.Until.Before(far) {
			k.out.Gaps = append(k.out.Gaps, fmt.Sprintf("%s was last checked on %s. What came out before %s wasn't looked at", s.Name, r.Until.Format(time.DateOnly), far.Format(time.DateOnly)))
			r.Until = far
		}
		k.reaches[s.Name] = r
		if r.Until.Before(k.out.Since) {
			k.out.Since = r.Until
		}
	}
	return nil
}

// floor is the first day that counts for a system.
func (k *checking) floor(source string) time.Time {
	r := k.reaches[source]
	floor := k.until.Add(-again)
	if r.Until.Before(floor) {
		floor = r.Until
	}
	if floor.Before(r.Began) {
		floor = r.Began
	}
	return floor
}

func (k *checking) run(ctx context.Context, systems []config.System) error {
	k.Say("reading %s and what came out since %s", count(len(systems), "system"), k.out.Since.Local().Format("2 January, 15:04"))
	from := k.until
	for _, s := range systems {
		if f := k.floor(s.Name); f.Before(from) {
			from = f
		}
	}
	var records []cve.Record
	var notices []investigate.Notice
	var unread []string
	var newsErr, listErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		newsErr = k.Sources.Changes(ctx, from, k.until, func(r cve.Record) { records = append(records, r) })
	})
	wg.Go(func() { k.lists, listErr = k.Sources.Sources(ctx) })
	wg.Go(func() { notices, unread = k.Sources.Advisories(ctx, from, k.out.Since, k.until) })
	var r Report
	k.found = k.read(ctx, systems, &r)
	wg.Wait()
	if err := cmp.Or(ctx.Err(), newsErr); err != nil {
		return err // without all the news, nothing can be called checked
	}
	if listErr != nil {
		r.Gaps = append(r.Gaps, "the lists of which packages a CVE is in couldn't all be read: "+listErr.Error())
	}
	k.out.Gaps, k.out.Systems = slices.Concat(k.out.Gaps, r.Gaps, unread), r.Total
	records = append(records, k.sort(notices)...)
	k.down = map[string]bool{}
	for _, u := range r.Unseen {
		k.down[u.System] = true
		k.out.Unseen = append(k.out.Unseen, u.System+": "+u.Why)
	}
	for _, f := range k.found {
		if blind(f.Inventory) {
			k.out.Unseen = append(k.out.Unseen, f.Name+": "+cmp.Or(first(f.Gaps), "its packages couldn't be read"))
		}
	}
	book, err := k.learn(ctx, k.found, &k.out.Gaps)
	if err != nil {
		return err
	}
	k.ix = index(k.found, book)

	if k.known, err = k.st.CVEs(ctx); err != nil {
		return err
	}
	now, err := k.st.Current(ctx)
	if err != nil {
		return err
	}
	k.current = map[string]map[string]store.Verdict{}
	for _, v := range now {
		if k.current[v.CVE] == nil {
			k.current[v.CVE] = map[string]store.Verdict{}
		}
		k.current[v.CVE][v.System] = v
	}

	cases, err := k.candidates(ctx, records)
	if err != nil {
		return err
	}
	if len(cases) > 0 {
		k.Say("%s may affect something here", count(len(cases), "CVE"))
	}
	k.decideAll(ctx, cases)
	if k.unjudged > 0 {
		k.gap(fmt.Sprintf("%s couldn't be judged by the newer rules: %s. They're tried again with the next check", count(k.unjudged, "open vulnerability"), k.unjudgedWhy))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if k.out.Pending, err = k.st.Pending(ctx); err != nil {
		return err
	}
	if k.out.Dropped, err = k.st.Dropped(ctx, k.o.Now); err != nil {
		return err
	}
	for _, s := range systems {
		if k.down[s.Name] {
			continue // it's caught up from where it was, once it's back
		}
		if err := k.st.Checked(ctx, s.Name, store.Reach{Began: k.reaches[s.Name].Began, Until: k.until}); err != nil {
			return err
		}
	}
	return nil
}

// candidate is a CVE with the systems that it has to be decided for.
type candidate struct {
	record cve.Record
	hits   [][]collect.Package // by position in found
	only   []int
	again  bool // only because the rules changed
	forced bool // a system is looked at again whatever was said before
}

// candidates finds what's new, what changed and what was left over.
func (k *checking) candidates(ctx context.Context, records []cve.Record) ([]candidate, error) {
	var out []candidate
	have := map[string]bool{}
	add := func(r cve.Record, hits []match.Hit, always bool) {
		id := r.CVEMetadata.CVEID
		if have[id] {
			return
		}
		if c, ok := k.narrow(ctx, r, hits, always); ok {
			have[id] = true
			out = append(out, c)
		}
	}

	var kernel []cve.Record
	var fresh []matched
	for _, r := range append(records, k.late(ctx, records)...) {
		id := r.CVEMetadata.CVEID
		published := r.Published()
		if _, known := k.known[id]; !known && k.news(r).Before(k.earliest()) && !k.theirs[id] {
			continue // an old one that somebody edited
		}
		if !published.Before(k.out.Since) {
			k.out.Published++
		}
		if match.IsKernel(r) {
			kernel = append(kernel, r)
			continue
		}
		hits := k.about(r)
		// however long the last check was ago, each is asked about at least once
		recent := k.until.Sub(published) < againLibraries || !published.Before(k.out.Since)
		if recent && !cve.IsAdvisory(id) {
			fresh = append(fresh, matched{r, hits})
			continue
		}
		// what a project says without a number is news here however old it is, as nobody else
		// tells. Most are fixed in the version that runs, which takes no more than a look
		add(r, hits, k.theirs[id])
	}
	k.kernels(kernel)
	for _, r := range kernel {
		// there are thousands, so only those that somebody can exploit get a verdict each
		if k.Sources.Known(ctx, r) != assess.NoneKnown {
			add(r, nil, false)
		}
	}
	for _, f := range k.libraries(ctx, fresh) {
		add(f.record, f.hits, false)
	}

	old, err := k.Sources.Exploited(ctx, k.out.Since)
	if err != nil {
		k.out.Gaps = append(k.out.Gaps, "CISA's list of exploited vulnerabilities couldn't be read: "+err.Error())
	}
	pending, err := k.st.Pending(ctx)
	if err != nil {
		return nil, err
	}
	numbered, err := k.renumber(ctx)
	if err != nil {
		return nil, err
	}
	old = append(old, numbered...)
	for _, id := range slices.Concat(old, slices.Sorted(maps.Keys(pending)), k.changed()) {
		if have[id] {
			continue
		}
		r, err := k.Sources.Record(ctx, id)
		if err != nil {
			k.out.Gaps = append(k.out.Gaps, id+" couldn't be looked at again: "+err.Error())
			continue
		}
		_, waiting := pending[id]
		add(r, k.about(r), waiting || slices.Contains(old, id))
		if waiting && !have[id] {
			if err := k.st.Unpend(ctx, id); err != nil {
				return nil, err
			}
		}
	}
	for _, c := range k.refresh(ctx, k.oldest(have)) {
		have[c.record.CVEMetadata.CVEID] = true
		out = append(out, c)
	}
	for _, c := range k.reread(ctx, have) {
		have[c.record.CVEMetadata.CVEID] = true
		out = append(out, c)
	}
	// last, so that what's new goes first if there's a limit and it's reached
	return append(out, k.revisit(ctx, have)...), ctx.Err()
}

// sort keeps what followed projects say about CVEs and gives the advisories that have none.
func (k *checking) sort(notices []investigate.Notice) []cve.Record {
	k.linked, k.theirs = map[string][]investigate.Notice{}, map[string]bool{}
	var out []cve.Record
	for _, n := range notices {
		switch {
		case n.Withdrawn:
		case n.CVE != "":
			k.linked[n.CVE] = append(k.linked[n.CVE], n)
		default:
			k.theirs[n.ID()] = k.theirs[n.ID()] || n.Repo != ""
			out = append(out, n.Record)
		}
	}
	return out
}

// news is when there was last something new to know about a CVE: when it was published or when an
// advisory on it could first be read. That can be weeks later and be the first to name a library.
func (k *checking) news(r cve.Record) time.Time {
	out := r.Published()
	for _, n := range k.linked[r.CVEMetadata.CVEID] {
		if n.Listed.After(out) {
			out = n.Listed
		}
	}
	return out
}

// late gives the CVEs that aren't new themselves but have a new advisory on something that's
// here. Their records are only fetched for those, as there are dozens a week.
func (k *checking) late(ctx context.Context, records []cve.Record) []cve.Record {
	have := map[string]bool{}
	for _, r := range records {
		have[r.CVEMetadata.CVEID] = true
	}
	var ids []string
	for id := range k.linked {
		var r cve.Record
		r.CVEMetadata.CVEID = id
		if !have[id] && !k.news(r).Before(k.earliest()) && len(k.about(r)) > 0 {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var out []cve.Record
	var mu sync.Mutex
	each(ids, 8, func(id string) {
		r, err := k.Sources.Record(ctx, id)
		if err != nil {
			k.gap(id + " has a new advisory but its record couldn't be read: " + err.Error())
			return
		}
		mu.Lock()
		defer mu.Unlock()
		out = append(out, r)
	})
	return out
}

// about gives what a record is about here.
func (k *checking) about(r cve.Record) []match.Hit {
	id := r.CVEMetadata.CVEID
	var libraries []match.Library
	for _, n := range k.linked[id] {
		libraries = append(libraries, n.Libraries()...)
	}
	hits := k.hits(k.ix, r, k.lists[id], libraries, k.linked[id])
	if cve.IsAdvisory(id) || match.IsKernel(r) {
		return hits
	}
	return append(hits, k.judged(id)...)
}

// judged gives the packages that earlier verdicts were about and that are still installed, in any
// version. Only an advisory may have named one. Those are only read while a CVE is new, so
// without this it would look as if the package had been removed.
func (k *checking) judged(id string) []match.Hit {
	var out []match.Hit
	for i := range k.found {
		v, ok := k.current[id][k.found[i].Name]
		if !ok {
			continue
		}
		for _, was := range strings.Split(v.Packages, ", ") {
			for n := range k.found[i].Packages {
				if p := &k.found[i].Packages[n]; was == p.Name || strings.HasPrefix(was, p.Name+" ") {
					out = append(out, match.Hit{System: i, Package: p})
				}
			}
		}
	}
	return out
}

// renumber closes advisories that nobody lists any more and those that have a CVE number
// now, as that takes over. It gives the numbers.
func (k *checking) renumber(ctx context.Context) ([]string, error) {
	var out []string
	for id, systems := range k.current {
		if !cve.IsAdvisory(id) {
			continue
		}
		var closed []store.Verdict
		for _, v := range systems {
			if v.Open() {
				closed = append(closed, v)
			}
		}
		if len(closed) == 0 {
			continue
		}
		number, gone, err := k.Sources.Standing(ctx, id)
		if err != nil {
			k.gap(id + " couldn't be looked at again: " + err.Error())
			continue
		}
		why := "It's called " + number + " now."
		if number == "" && !gone {
			continue
		} else if number == "" {
			why = "The advisory was withdrawn or its project isn't followed any more."
		} else {
			out = append(out, number)
		}
		for i := range closed {
			detail, err := json.Marshal(Verdict{Systems: []string{closed[i].System}, Verdict: Gone, Reason: why, Settled: true})
			if err != nil {
				return out, err
			}
			closed[i].Verdict, closed[i].Urgency, closed[i].Detail, closed[i].Packages, closed[i].Fix = Gone, "", detail, "", ""
		}
		changed, err := k.st.Save(ctx, k.known[id], closed, time.Now())
		if err != nil {
			return out, err
		}
		k.out.Changed = append(k.out.Changed, changed...)
		delete(k.current, id)
	}
	slices.Sort(out)
	return out, nil
}

// refresh asks the distributions again about what's still open. Most of the time nothing has
// changed, so it's done without Claude.
func (k *checking) refresh(ctx context.Context, ids []string) []candidate {
	var out []candidate
	var mu sync.Mutex
	each(ids, 8, func(id string) {
		r, err := k.Sources.Record(ctx, id)
		if err != nil {
			return // it's still the oldest, so it's tried again next time
		}
		says, err := k.Sources.Rulings(ctx, id)
		if err != nil || len(says.Gaps) > 0 {
			return
		}
		c := candidate{record: r, hits: perSystem(len(k.found), k.about(r))}
		for i, f := range k.found {
			v, ok := k.current[id][f.Name]
			if !ok || !v.Open() || len(c.hits[i]) == 0 {
				continue
			}
			if _, settled := says.Settle(f.OS, c.hits[i]); settled || says.FixFor(f.OS, c.hits[i][0]) != v.Fix {
				c.only = append(c.only, i)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if len(c.only) > 0 {
			out = append(out, c)
		} else if err := k.st.Looked(ctx, id, time.Now()); err != nil {
			k.gap(err.Error())
		}
	})
	return out
}

func (k *checking) earliest() time.Time {
	out := k.until
	for source := range k.reaches {
		if f := k.floor(source); f.Before(out) {
			out = f
		}
	}
	return out
}

// narrow leaves the systems that need a verdict. always takes in a CVE from before a system's
// first day.
func (k *checking) narrow(ctx context.Context, r cve.Record, hits []match.Hit, always bool) (candidate, bool) {
	id := r.CVEMetadata.CVEID
	c := candidate{record: r, hits: perSystem(len(k.found), hits)}
	news := k.news(r)
	fixed := map[int]bool{}
	for _, h := range hits {
		if was, seen := fixed[h.System]; !seen || was {
			fixed[h.System] = h.Fixed
		}
	}
	edited := k.known[id].Record != "" && k.known[id].Record != fingerprint(r)
	for i, f := range k.found {
		before, judged := k.current[id][f.Name]
		runs := len(c.hits[i]) > 0 || match.IsKernel(r) && f.Kernel != nil
		settles := k.theirs[id] && before.Open() && fixed[i] // code can tell now, though it couldn't before
		switch {
		case !runs && !judged:
			continue
		case judged && before.Packages == k.packages(r, f, c.hits[i]) && !edited && !k.due(ctx, id, r, before) && !settles:
			continue
		case !judged && !always && news.Before(k.floor(f.From.Name)):
			continue
		case !judged && fixed[i]:
			// taken for fixed by its version. Nobody sees this, so it's written down
			detail, err := json.Marshal(installed(f.OS, c.hits[i]))
			if err == nil {
				err = k.st.Drop(ctx, store.Drop{CVE: id, System: f.Name, Packages: strings.Join(named(c.hits[i]), ", "), Detail: detail, At: k.o.Now})
			}
			if err != nil {
				k.gap(err.Error())
			}
			continue
		}
		c.only = append(c.only, i)
	}
	for name, v := range k.current[id] {
		if v.Verdict != Gone && !k.down[v.Source] && !slices.ContainsFunc(k.found, func(f Found) bool { return f.Name == name }) && k.reaches[v.Source] != (store.Reach{}) {
			c.forced = true // something has to be said about a system that went away
		}
	}
	return c, len(c.only) > 0 || c.forced
}

// due reports whether an open verdict deserves another look: an exploit turned up.
func (k *checking) due(ctx context.Context, id string, r cve.Record, v store.Verdict) bool {
	if !v.Open() {
		return false
	}
	return assess.Worse(k.Sources.Known(ctx, r), k.known[id].Exploit)
}

// packages says which versions a verdict is about.
func (k *checking) packages(r cve.Record, f Found, hits []collect.Package) string {
	if match.IsKernel(r) {
		if f.Kernel == nil {
			return ""
		}
		return kernelNow(f)
	}
	p := named(hits)
	slices.Sort(p)
	if f.Settings != "" && slices.ContainsFunc(hits, func(h collect.Package) bool { return theProgram(f.Inventory, h) }) {
		p = append(p, withSettings+f.Settings)
	}
	return strings.Join(p, ", ")
}

// withSettings goes before what a program's settings were when a verdict was reached. Turning
// an option on matters as much as another version.
const withSettings = "settings "

// theProgram reports whether a package is what the system is for, so that its settings bear on
// it. A fault in Argo CD's copy of curl doesn't depend on Argo CD's options.
func theProgram(i collect.Inventory, p collect.Package) bool {
	image := match.Image(i)
	return p.Type == "container image" || match.MainRepo(p, image) != "" || strings.EqualFold(p.Name, image.Name)
}

// kernelNow is a kernel with what it refuses to load, as taking that out matters as much as
// another version.
func kernelNow(f Found) string {
	s := "Linux " + f.Kernel.Version
	if len(f.Kernel.Refused) > 0 {
		s += ", refuses " + strings.Join(f.Kernel.Refused, " ")
	}
	return s
}

// changed gives CVEs with an open verdict on a system whose packages aren't what they were.
func (k *checking) changed() []string {
	installed, kernels, settings := map[string]map[string]bool{}, map[string]string{}, map[string]string{}
	for _, f := range k.found {
		has := map[string]bool{}
		for _, p := range f.Packages {
			has[strings.TrimSpace(p.Name+" "+p.Version)] = true
		}
		installed[f.Name], settings[f.Name] = has, f.Settings
		if f.Kernel != nil {
			kernels[f.Name] = kernelNow(f)
		}
	}
	var out []string
	for id, systems := range k.current {
		for name, v := range systems {
			has, there := installed[name]
			if i := strings.LastIndex(v.Packages, withSettings); i >= 0 && there && v.Verdict != Gone && !k.down[v.Source] && v.Packages[i+len(withSettings):] != settings[name] {
				out = append(out, id) // also one that was closed, as an option that was off may be on
				break
			}
			onKernel := strings.HasPrefix(v.Packages, "Linux ")
			// a kernel that isn't affected for what it refuses to load is, once that's gone
			refused := onKernel && strings.Contains(v.Packages, "refuses")
			if !v.Open() && !refused || k.down[v.Source] || k.reaches[v.Source] == (store.Reach{}) {
				continue
			}
			if onKernel && there {
				if kernels[name] != v.Packages {
					out = append(out, id)
					break
				}
				continue
			}
			if !there || slices.ContainsFunc(strings.Split(v.Packages, ", "), func(p string) bool { return p != "" && !has[p] && !strings.HasPrefix(p, withSettings) }) {
				out = append(out, id)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

// ownRules changes when code judges in another way: who can reach a system, how urgent that makes
// it or what's said about the system. Raise it with any such change.
const ownRules = 3

func rules() string { return fmt.Sprintf("%d-%s", ownRules, assess.Rules()) }

// revisit gives open verdicts that were reached by other rules, the most urgent first.
func (k *checking) revisit(ctx context.Context, already map[string]bool) []candidate {
	rank := []assess.Urgency{assess.Urgent, assess.Soon, assess.Later}
	worst := map[string]int{}
	var ids []string
	for id, systems := range k.current {
		if already[id] || k.known[id].Rules == rules() {
			continue
		}
		for _, v := range systems {
			if !v.Open() || k.down[v.Source] {
				continue
			}
			if _, seen := worst[id]; !seen {
				ids, worst[id] = append(ids, id), len(rank)
			}
			if i := slices.Index(rank, v.Urgency); i >= 0 {
				worst[id] = min(worst[id], i)
			}
		}
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Or(worst[a]-worst[b], strings.Compare(b, a)) })
	if len(ids) == 0 {
		return nil
	}
	now := min(len(ids), revisited)
	used, limited := 0, false
	if k.o.DailyLimit > 0 { // half of them are kept for what's new
		var err error
		if used, err = k.st.Used(ctx, time.Now()); err != nil {
			k.gap(err.Error())
			return nil
		}
		room := max(0, (k.o.DailyLimit/2-used)/callsEach)
		now, limited = min(now, room), room < now
	}
	if left := len(ids) - now; left > 0 {
		why := ""
		if limited {
			why = fmt.Sprintf(". %d of the %d questions that claude.daily_limit allows in 24 hours have been used and half are kept for new vulnerabilities", used, k.o.DailyLimit)
		}
		k.gap(fmt.Sprintf("%s still to be judged by the newer rules. That carries on with the next check%s", count(left, "open vulnerability"), why))
	}
	ids = ids[:now]
	var out []candidate
	var mu sync.Mutex
	each(ids, 8, func(id string) {
		r, err := k.Sources.Record(ctx, id)
		if err != nil {
			return // next time
		}
		c := candidate{record: r, hits: perSystem(len(k.found), k.about(r)), again: true}
		for i, f := range k.found {
			if v, ok := k.current[id][f.Name]; ok && v.Open() && (len(c.hits[i]) > 0 || match.IsKernel(r) && f.Kernel != nil) {
				c.only = append(c.only, i)
			}
		}
		if len(c.only) > 0 {
			mu.Lock()
			defer mu.Unlock()
			out = append(out, c)
		}
	})
	if len(out) > 0 {
		k.Say("judging %s again, as the rules have changed. That can take a few minutes", count(len(out), "open one"))
	}
	return out
}

// oldest gives open CVEs that nobody has asked the distributions about for the longest, at
// least a day.
func (k *checking) oldest(already map[string]bool) []string {
	var out []string
	for id, systems := range k.current {
		if already[id] || k.until.Sub(k.known[id].Looked) < 24*time.Hour {
			continue
		}
		for _, v := range systems {
			if v.Open() {
				out = append(out, id)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(k.known[a].Looked.Compare(k.known[b].Looked), strings.Compare(a, b))
	})
	return out[:min(len(out), refreshed)]
}

type matched struct {
	record cve.Record
	hits   []match.Hit
}

// libraries adds what the advisories that records link to name here. A record may name one
// system's package and its advisory another's.
func (k *checking) libraries(ctx context.Context, records []matched) []matched {
	failed := 0
	var mu sync.Mutex
	at := make([]int, len(records))
	for i := range at {
		at[i] = i
	}
	each(at, 16, func(i int) {
		l, err := k.Sources.Libraries(ctx, records[i].record)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			failed++
		}
		records[i].hits = append(records[i].hits, k.ix.Listed(nil, l)...)
	})
	if failed > 0 {
		k.out.Gaps = append(k.out.Gaps, fmt.Sprintf("the advisories of %s couldn't be read, so a library may have been missed", count(failed, "CVE")))
	}
	return slices.DeleteFunc(records, func(m matched) bool { return len(m.hits) == 0 })
}

// kernels says how far behind each kernel is, in place of a verdict on every fault. It counts the
// faults published or updated since the last check, which can be a handful one day and hundreds the
// next, as the kernel's CVE team publishes in batches. So the line says which days it covers.
func (k *checking) kernels(records []cve.Record) {
	if len(records) == 0 {
		return
	}
	var versions []string
	by := map[string][]Found{}
	for _, f := range k.found {
		if f.Kernel != nil {
			if by[f.Kernel.Version] == nil {
				versions = append(versions, f.Kernel.Version)
			}
			by[f.Kernel.Version] = append(by[f.Kernel.Version], f)
		}
	}
	for _, v := range versions {
		var sum match.Kernel
		for _, r := range records {
			sum.Add(r, *by[v][0].Kernel)
		}
		line := fmt.Sprintf("Linux %s on %s: %d of the %d kernel faults published or updated since %s aren't known to be fixed",
			v, strings.Join(names(by[v]), ", "), len(sum.Open), len(records), k.out.Since.Local().Format("2 January"))
		if sum.Newest != "" {
			line += ". " + sum.Newest + " has every fix known for its series"
		}
		k.out.Kernels = append(k.out.Kernels, line)
	}
}

// decideAll goes through the candidates side by side and keeps each verdict as it comes, so
// that stopping halfway loses nothing.
func (k *checking) decideAll(ctx context.Context, cases []candidate) {
	quiet := k.Engine
	quiet.Say = func(string, ...any) {}
	done := 0
	each(cases, max(4, k.Parallel), func(c candidate) {
		if ctx.Err() != nil {
			return
		}
		err := k.decideOne(ctx, quiet, c)
		k.mu.Lock()
		defer k.mu.Unlock()
		done++
		if err != nil && ctx.Err() == nil {
			k.out.Gaps = append(k.out.Gaps, c.record.CVEMetadata.CVEID+": "+err.Error())
		}
		if done%25 == 0 {
			k.Say("%d of %d done", done, len(cases))
		}
	})
}

func (k *checking) decideOne(ctx context.Context, e Engine, c candidate) error {
	id := c.record.CVEMetadata.CVEID
	file, err := e.Sources.Build(ctx, id)
	if err != nil {
		return errors.Join(err, k.st.Pend(ctx, id, err.Error(), k.o.Now))
	}
	var found []Found
	var hits [][]collect.Package
	for _, i := range c.only {
		found, hits = append(found, k.found[i]), append(hits, c.hits[i])
	}
	judge := func(file investigate.CaseFile, found []Found, hits [][]collect.Package) Report {
		r := Report{CVE: id, Title: title(c.record), Published: day(c.record.CVEMetadata.DatePublished), Kernel: match.IsKernel(c.record)}
		e.judge(ctx, &r, c.record, file, func() investigate.CaseFile { return file }, found, hits, packageKey, true)
		return r
	}
	r := judge(file, found, hits)

	// the web is only searched for what would be an alert
	alerts := map[string]bool{}
	for _, v := range r.Verdicts {
		if !v.Settled && v.Like == "" && (v.Urgency == assess.Urgent || v.Urgency == assess.Soon) {
			for _, s := range v.Systems {
				alerts[s] = true
			}
		}
	}
	for _, v := range r.Verdicts { // with those that took their verdict from one
		if v.Like != "" && alerts[v.Like] {
			for _, s := range v.Systems {
				alerts[s] = true
			}
		}
	}
	if len(alerts) > 0 && e.Sources.Research(ctx, &file) == nil {
		var some []Found
		var theirs [][]collect.Package
		for i, f := range found {
			if alerts[f.Name] {
				some, theirs = append(some, f), append(theirs, hits[i])
			}
		}
		if after := judge(file, some, theirs); len(after.Unseen) == 0 {
			r.Verdicts = append(slices.DeleteFunc(r.Verdicts, func(v Verdict) bool { return alerts[v.Systems[0]] }), after.Verdicts...)
			r.Exploit = after.Exploit
		}
	}
	return k.keep(ctx, c, r, file, found, hits)
}

func (k *checking) keep(ctx context.Context, c candidate, r Report, file investigate.CaseFile, found []Found, hits [][]collect.Package) error {
	at := map[string]int{}
	for i, f := range found {
		at[f.Name] = i
	}
	var out []store.Verdict
	say := func(system, source string, v Verdict, software, packages, fix string) error {
		v.Systems, v.group = []string{system}, nil
		b, err := json.Marshal(v)
		out = append(out, store.Verdict{System: system, Source: source, Verdict: v.Verdict, Urgency: v.Urgency, Software: software, Packages: packages, Fix: fix, Detail: b})
		return err
	}
	for _, v := range r.Verdicts {
		for _, s := range v.Systems {
			i := at[s]
			v.Link = link(c.record)
			v.Installed = installed(found[i].OS, hits[i])
			software, fix := "Linux", ""
			if len(hits[i]) > 0 {
				software = cmp.Or(k.project(c.record, found[i]), hits[i][0].Source, hits[i][0].Name)
				fix = file.FixFor(found[i].OS, hits[i][0])
			}
			if err := say(s, found[i].From.Name, v, software, k.packages(c.record, found[i], hits[i]), fix); err != nil {
				return err
			}
		}
	}
	id := r.CVE
	for _, s := range r.NotInstalled {
		if before, ok := k.current[id][s]; ok {
			if err := say(s, before.Source, Verdict{Verdict: assess.NotAffected, Reason: before.Software + " isn't installed any more.", Settled: true}, before.Software, "", ""); err != nil {
				return err
			}
		}
	}
	for name, before := range k.current[id] {
		if c.forced && before.Verdict != Gone && !k.down[before.Source] && !slices.ContainsFunc(k.found, func(f Found) bool { return f.Name == name }) {
			if err := say(name, before.Source, Verdict{Verdict: Gone, Reason: "This system isn't there any more.", Settled: true}, before.Software, "", ""); err != nil {
				return err
			}
		}
	}
	var why string
	for _, u := range r.Unseen {
		if w, ok := strings.CutPrefix(u.Why, notAssessed); ok {
			why = w
		}
	}
	says := store.CVE{ID: id, Title: r.Title, Published: r.Published, Exploit: r.Exploit, Record: fingerprint(c.record), Again: c.again}
	if why == "" && k.all(id, out) {
		says.Rules = rules()
	}
	changed, err := k.st.Save(ctx, says, out, time.Now())
	if err != nil {
		return err
	}
	if c.again { // better rules are only news when something turns out to be worse
		changed = slices.DeleteFunc(changed, func(v store.Verdict) bool { return !v.WorseThan(k.current[id][v.System]) })
	}
	k.mu.Lock()
	k.out.Changed = append(k.out.Changed, changed...)
	k.out.Matched++
	k.out.Assessed += len(r.Verdicts)
	k.mu.Unlock()
	if why != "" && c.again { // there's a verdict already, but that it's still the old one has to be said
		k.mu.Lock()
		defer k.mu.Unlock()
		k.unjudged, k.unjudgedWhy = k.unjudged+1, why
		return nil
	}
	if why != "" && ctx.Err() == nil {
		return k.st.Pend(ctx, id, why, k.o.Now)
	}
	return nil
}

// all reports whether every open verdict on a CVE is among the new ones.
func (k *checking) all(id string, now []store.Verdict) bool {
	for name, v := range k.current[id] {
		if v.Open() && !k.down[v.Source] && !slices.ContainsFunc(now, func(n store.Verdict) bool { return n.System == name }) {
			return false
		}
	}
	return true
}

func (k *checking) gap(s string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.out.Gaps = append(k.out.Gaps, s)
}

// fingerprint changes when what a record says does. Most edits only touch its dates.
func fingerprint(r cve.Record) string {
	r.Containers.ADP = nil // what CISA adds to nearly every one within a day isn't news
	sum := sha256.Sum256([]byte(r.Summary()))
	return hex.EncodeToString(sum[:8])
}

func each[T any](all []T, parallel int, do func(T)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for _, x := range all {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			do(x)
		})
	}
	wg.Wait()
}
