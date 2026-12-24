package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// feed is the CVE list and everything else that's public, at one moment.
type feed struct {
	records   []cve.Record
	fixes     map[string][]investigate.Fix
	sources   map[string][]string
	libraries map[string][]match.Library
	known     map[string]assess.Exploit
	exploited []string
	down      error
	searched  *[]string
	notices   []investigate.Notice
	standing  map[string]string // what an advisory is called now or "gone"
	edited    []string          // old records that are among the changes
}

func (f feed) Number(_ context.Context, id string) (string, error) { return id, nil }
func (f feed) Record(_ context.Context, id string) (cve.Record, error) {
	for _, r := range f.records {
		if r.CVEMetadata.CVEID == id {
			return r, nil
		}
	}
	return cve.Record{}, errors.New("not found")
}
func (f feed) Build(ctx context.Context, id string) (investigate.CaseFile, error) {
	r, err := f.Record(ctx, id)
	return investigate.CaseFile{CVE: id, Record: r.Summary(), Exploit: assess.Exploit(or(string(f.known[id]), string(assess.NoneKnown))), Fixes: f.fixes[id]}, err
}
func (f feed) Rulings(ctx context.Context, id string) (investigate.CaseFile, error) {
	return f.Build(ctx, id)
}
func (f feed) Research(_ context.Context, c *investigate.CaseFile) error {
	if f.searched != nil {
		*f.searched = append(*f.searched, c.CVE)
	}
	return nil
}
func (f feed) Linked(_ context.Context, id string) (out []investigate.Notice, _ error) {
	for _, n := range f.notices {
		if n.CVE == id {
			out = append(out, n)
		}
	}
	return out, nil
}
func (f feed) Advisories(context.Context, time.Time, time.Time, time.Time) ([]investigate.Notice, []string) {
	return f.notices, nil
}
func (f feed) Standing(_ context.Context, id string) (string, bool, error) {
	s := f.standing[id]
	if s == "gone" {
		return "", true, nil
	}
	return s, false, nil
}
func (f feed) Lists(_ context.Context, r cve.Record) ([]string, []match.Library, error) {
	id := r.CVEMetadata.CVEID
	return f.sources[id], f.libraries[id], nil
}
func (f feed) Changes(_ context.Context, since, now time.Time, use func(cve.Record)) error {
	for _, r := range f.records {
		if !r.Published().Before(since) && !r.Published().After(now) || slices.Contains(f.edited, r.CVEMetadata.CVEID) {
			use(r)
		}
	}
	return f.down
}
func (f feed) Exploited(context.Context, time.Time) ([]string, error) { return f.exploited, nil }
func (f feed) Sources(context.Context) (map[string][]string, error)   { return f.sources, nil }
func (f feed) Libraries(_ context.Context, r cve.Record) ([]match.Library, error) {
	return f.libraries[r.CVEMetadata.CVEID], nil
}
func (f feed) Known(_ context.Context, r cve.Record) assess.Exploit {
	return assess.Exploit(or(string(f.known[r.CVEMetadata.CVEID]), string(assess.NoneKnown)))
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

var noon = time.Date(2031, 1, 10, 12, 0, 0, 0, time.UTC)

// about makes a record for a product, published some time before noon.
func about(id, product string, before time.Duration, fixed string) cve.Record {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.State, r.CVEMetadata.DatePublished = id, "PUBLISHED", noon.Add(-before).Format(time.RFC3339)
	a := cve.Affected{Vendor: product, Product: product}
	if fixed != "" {
		a.Versions = []cve.Version{{Version: "0", Status: "affected", LessThan: fixed}}
	}
	r.Containers.CNA = cve.Container{Title: "Fault in " + product, Affected: []cve.Affected{a}}
	return r
}

type lab struct {
	t     *testing.T
	st    *store.Store
	feed  feed
	sys   systems
	model *oracle
	limit int

	projects []match.Project
}

func newLab(t *testing.T) *lab {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &lab{t: t, st: st, limit: 100, sys: systems{"web": {{Inventory: inventory("web", "debian 13", "1.26.3-3")}}},
		model: &oracle{answer: func(in string) string { return says("affected", "none", "", in) }}}
}

func (l *lab) check(at time.Time, names ...string) Checked {
	l.t.Helper()
	c, err := l.tryCheck(at, names...)
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *lab) tryCheck(at time.Time, names ...string) (Checked, error) {
	if names == nil {
		names = []string{"web"}
	}
	g := NewGate(2)
	e := Engine{Sources: l.feed, Reader: l.sys, Model: g.Through(l.model), Names: &shelf{}, Parallel: 2, Say: func(string, ...any) {}, Gate: g, Projects: l.projects}
	return e.Check(context.Background(), l.st, pick(names...), Options{CatchUp: 7 * day24, DailyLimit: l.limit, KeepRuns: 90 * day24, Now: at})
}

const day24 = 24 * time.Hour

func said(vs []store.Verdict) []string {
	var out []string
	for _, v := range vs {
		out = append(out, strings.Join([]string{v.CVE, v.System, string(v.Verdict)}, " "))
	}
	slices.Sort(out)
	return out
}

func (l *lab) expect(what string, got []store.Verdict, want ...string) {
	l.t.Helper()
	if g := said(got); !slices.Equal(g, want) {
		l.t.Errorf("%s: got %q, want %q", what, g, want)
	}
}

func TestCheckFindsWhatsNewOnce(t *testing.T) {
	l := newLab(t)
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, ""), about("CVE-2031-1002", "redis", day24, ""), about("CVE-2030-1", "nginx", 30*day24, "")}
	c := l.check(noon)
	l.expect("the first check", c.Changed, "CVE-2031-1001 web affected")
	if c.Published != 2 || c.Matched != 1 || c.Systems != 1 {
		t.Errorf("run: %+v", c.Run)
	}
	asked := len(l.model.asked)
	l.expect("again", l.check(noon.Add(time.Hour)).Changed)
	if len(l.model.asked) != asked {
		t.Error("it paid twice for the same answer")
	}
	l.feed.records = append(l.feed.records, about("CVE-2031-1003", "nginx", -day24, ""))
	l.expect("the next day", l.check(noon.Add(2*day24)).Changed, "CVE-2031-1003 web affected")
}

// F6: nothing is lost to a week off or to a system that was down.
func TestCheckCatchesUp(t *testing.T) {
	l := newLab(t)
	l.sys["db"] = []Found{{Inventory: inventory("db", "debian 13", "1.26.3-3")}}
	l.check(noon, "web", "db")
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", -day24, "")}
	db := l.sys["db"]
	delete(l.sys, "db")
	c := l.check(noon.Add(2*day24), "web", "db")
	l.expect("with one down", c.Changed, "CVE-2031-1001 web affected")
	if len(c.Unseen) != 1 || !strings.Contains(c.Unseen[0], "no route to host") {
		t.Errorf("unseen: %q", c.Unseen)
	}
	l.sys["db"] = db
	l.expect("a month later, when it's back", l.check(noon.Add(30*day24), "web", "db").Changed, "CVE-2031-1001 db affected")

	c = l.check(noon.Add(120*day24), "web", "db")
	if len(c.Gaps) != 2 || !strings.Contains(c.Gaps[0], "wasn't looked at") {
		t.Errorf("after too long off it has to say what it skipped: %q", c.Gaps)
	}
}

func TestWithoutTheNewsNothingIsChecked(t *testing.T) {
	l := newLab(t)
	l.check(noon)
	l.feed.down = errors.New("the CVE list's changes for 2031-01-11: timeout")
	if _, err := l.tryCheck(noon.Add(2 * day24)); err == nil {
		t.Fatal("it said nothing was wrong")
	}
	l.feed = feed{records: []cve.Record{about("CVE-2031-1001", "nginx", -day24, "")}}
	l.expect("once it's back", l.check(noon.Add(20*day24)).Changed, "CVE-2031-1001 web affected")
}

// N.7: with the day's calls used up, what matched is known about and done later.
func TestTheLimitLeavesNothingBehind(t *testing.T) {
	l := newLab(t)
	for _, id := range []string{"CVE-2031-1001", "CVE-2031-1002", "CVE-2031-1003"} {
		l.feed.records = append(l.feed.records, about(id, "nginx", day24, ""))
	}
	l.check(noon.Add(-8 * day24)) // learns the names
	l.limit = 1
	c := l.check(noon)
	if len(c.Changed)+len(c.Pending) != 3 || len(c.Pending) < 2 || !strings.Contains(c.Pending["CVE-2031-1003"]+c.Pending["CVE-2031-1002"], "daily_limit") {
		t.Fatalf("changed %q, pending %v", said(c.Changed), c.Pending)
	}
	l.limit = 100
	// long after they'd have been new
	later := l.check(noon.Add(40 * day24))
	if n := len(c.Changed) + len(later.Changed); n != 3 || len(later.Pending) != 0 {
		t.Errorf("%d of 3 assessed, still waiting: %v", n, later.Pending)
	}
}

// D6: it's looked at again when something changes.
func TestVerdictsFollowTheSystem(t *testing.T) {
	l := newLab(t)
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.check(noon)
	l.feed.fixes = map[string][]investigate.Fix{"CVE-2031-1001": {{Release: "debian 13", Package: "nginx", Status: investigate.Fixed, Version: "1.26.3-3+deb13u1", From: investigate.Source{Name: "Debian", Trust: assess.Distribution}}}}
	c := l.check(noon.Add(30 * day24))
	l.expect("a fix came out", c.Changed, "CVE-2031-1001 web affected")
	if len(c.Changed) == 1 && c.Changed[0].Fix != "1.26.3-3+deb13u1" {
		t.Errorf("the fix: %+v", c.Changed[0])
	}
	l.sys["web"] = []Found{{Inventory: inventory("web", "debian 13", "1.26.3-3+deb13u1")}}
	l.expect("it was installed", l.check(noon.Add(31*day24)).Changed, "CVE-2031-1001 web not_affected")

	l.feed.records = append(l.feed.records, about("CVE-2031-1002", "nginx", -31*day24, ""))
	l.check(noon.Add(32 * day24))
	l.sys["web"][0].Packages = []collect.Package{{Type: "deb", Name: "curl", Version: "8"}}
	l.expect("nginx was removed", l.check(noon.Add(33*day24)).Changed, "CVE-2031-1002 web not_affected")
}

func TestASystemThatWentAway(t *testing.T) {
	l := newLab(t)
	l.sys["lab"] = []Found{{Inventory: inventory("one", "debian 13", "1.26.3-3")}, {Inventory: inventory("two", "debian 13", "1.26.3-3")}}
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.expect("at first", l.check(noon, "lab").Changed, "CVE-2031-1001 one affected", "CVE-2031-1001 two affected")
	if len(l.model.asked) != 2 { // before searching the web and after
		t.Errorf("the same packages took %d calls", len(l.model.asked))
	}
	all := l.sys["lab"]
	l.sys["lab"] = all[:1]
	l.expect("one was deleted", l.check(noon.Add(day24), "lab").Changed, "CVE-2031-1001 two gone")
	delete(l.sys, "lab")
	l.expect("the cluster is down, not gone", l.check(noon.Add(2*day24), "lab").Changed)
}

// Nobody is told about these, so they have to be somewhere.
func TestWhatCodeDropsIsWrittenDown(t *testing.T) {
	l := newLab(t)
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "1.26.1")}
	if c := l.check(noon); len(c.Changed) != 0 || c.Dropped != 1 {
		t.Errorf("changed %q, dropped %d", said(c.Changed), c.Dropped)
	}
}

func TestLateNews(t *testing.T) {
	l := newLab(t)
	l.sys["web"][0].Packages = append(l.sys["web"][0].Packages, collect.Package{Type: "npm", Name: "@sigstore/core", Version: "3.0.0"})
	l.feed.records = []cve.Record{about("CVE-2031-1001", "urllib3", day24, ""), about("CVE-2031-1002", "sigstore-js", day24, ""), about("CVE-2029-7", "nginx", 600*day24, "")}
	l.expect("nothing by name", l.check(noon).Changed)
	l.feed.sources = map[string][]string{"CVE-2031-1001": {"nginx"}}
	l.feed.libraries = map[string][]match.Library{"CVE-2031-1002": {{Ecosystem: "npm", Name: "@sigstore/core"}}}
	l.expect("days later, when others have looked", l.check(noon.Add(4*day24)).Changed, "CVE-2031-1001 web affected", "CVE-2031-1002 web affected")
	l.feed.exploited = []string{"CVE-2029-7"}
	l.expect("an old one is used in attacks", l.check(noon.Add(5*day24)).Changed, "CVE-2029-7 web affected")
}

// Only the advisory says which library it's in. That has to hold for as long as it's installed and
// however long ago the last check was.
func TestWhatOnlyAnAdvisoryNames(t *testing.T) {
	const id = "CVE-2031-1001"
	with := func() *lab {
		l := newLab(t)
		l.sys["web"][0].Packages = append(l.sys["web"][0].Packages, collect.Package{Type: "npm", Name: "@sigstore/core", Version: "3.0.0"})
		l.feed.records = []cve.Record{about(id, "sigstore-js", day24, "")}
		l.feed.libraries = map[string][]match.Library{id: {{Ecosystem: "npm", Name: "@sigstore/core"}}}
		return l
	}
	l := with()
	l.expect("at first", l.check(noon).Changed, id+" web affected")
	for _, days := range []time.Duration{3, 8, 12, 20, 40} {
		l.expect(fmt.Sprintf("%d days later", days), l.check(noon.Add(days*day24)).Changed)
	}
	l.sys["web"][0].Packages = l.sys["web"][0].Packages[:1]
	l.expect("once it's removed", l.check(noon.Add(41*day24)).Changed, id+" web not_affected")

	l = with()
	l.check(noon.Add(-30 * day24))
	l.expect("published 12 days before the next check", l.check(noon.Add(11*day24)).Changed, id+" web affected")

	// GitHub's own list names it too, though the record doesn't link to that
	// one system has it by name and the other doesn't
	l = with()
	l.sys["named"] = []Found{{Inventory: collect.Inventory{Name: "named", Packages: []collect.Package{{Type: "deb", Name: "sigstore-js", Version: "3"}}}}}
	l.expect("both at first", l.check(noon, "web", "named").Changed, id+" named affected", id+" web affected")
	for _, days := range []time.Duration{8, 20} {
		l.expect(fmt.Sprintf("both, %d days later", days), l.check(noon.Add(days*day24), "web", "named").Changed)
	}
	l.sys["web"][0].Packages[1].Version = "3.0.1"
	l.expect("a newer version is judged again", l.check(noon.Add(21*day24), "web", "named").Changed, id+" web affected")

	l = with()
	l.feed.libraries = nil
	n := notice("GHSA-2222-2222-2222", id, "", "9.0.0", day24)
	n.Record.Containers.CNA.Affected[0].Product, n.Record.Containers.CNA.Affected[0].CollectionURL = "@sigstore/core", "npm"
	l.feed.notices = []investigate.Notice{n}
	l.expect("by GitHub's list", l.check(noon).Changed, id+" web affected")
}

// GitHub can take weeks to list a CVE and may be the first to name the library.
func TestAnAdvisoryWeeksLater(t *testing.T) {
	const id, other, elsewhere = "CVE-2031-1001", "CVE-2031-1002", "CVE-2031-1003"
	listed := func(ghsa, number, library string, at time.Time) investigate.Notice {
		n := notice(ghsa, number, "", "9.0.0", 0)
		n.Record.Containers.CNA.Affected[0].Product, n.Record.Containers.CNA.Affected[0].CollectionURL = library, "npm"
		n.Listed = at
		return n
	}
	with := func() *lab {
		l := newLab(t)
		l.sys["web"][0].Packages = append(l.sys["web"][0].Packages, collect.Package{Type: "npm", Name: "@sigstore/core", Version: "3.0.0"})
		l.feed.records = []cve.Record{about(id, "sigstore-js", day24, ""), about(other, "sigstore-js", day24, "")}
		return l
	}
	l := with()
	l.expect("nobody names it yet", l.check(noon).Changed)
	at := noon.Add(40 * day24)
	l.expect("still", l.check(at.Add(-day24)).Changed)
	l.feed.notices = []investigate.Notice{
		listed("GHSA-2222-2222-2222", id, "@sigstore/core", at.Add(-time.Hour)),
		listed("GHSA-3333-3333-3333", elsewhere, "not-installed", at.Add(-time.Hour)), // has no record to read
	}
	c := l.check(at)
	l.expect("40 days later", c.Changed, id+" web affected")
	if len(c.Gaps) > 0 {
		t.Errorf("one that isn't installed was looked up: %q", c.Gaps)
	}
	l.expect("only once", l.check(at.Add(day24)).Changed)
	l.feed.notices = nil
	l.expect("nor once the list has moved on", l.check(at.Add(30*day24)).Changed)

	// the record was edited at the same time, so it's among the changes too
	l = with()
	l.feed.records[0].CVEMetadata.DatePublished = noon.Add(-300 * day24).Format(time.RFC3339)
	l.feed.edited = []string{id}
	l.check(noon)
	l.feed.notices = []investigate.Notice{listed("GHSA-2222-2222-2222", id, "@sigstore/core", noon.Add(time.Hour))}
	l.expect("an old one that was edited", l.check(noon.Add(day24)).Changed, id+" web affected")

	// what was listed before a system was added isn't news there
	l = with()
	l.feed.records = l.feed.records[:1]
	l.feed.records[0].CVEMetadata.DatePublished = noon.Add(-300 * day24).Format(time.RFC3339)
	l.feed.notices = []investigate.Notice{listed("GHSA-2222-2222-2222", id, "@sigstore/core", noon.Add(-10*day24))}
	l.expect("listed before the first check looks", l.check(noon).Changed)

	l = with()
	l.feed.records = nil
	l.feed.notices = []investigate.Notice{listed("GHSA-2222-2222-2222", id, "@sigstore/core", noon.Add(-time.Hour))}
	if c := l.check(noon); len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], id+" has a new advisory") {
		t.Errorf("a record that can't be read isn't said: %q", c.Gaps)
	}
}

func TestAnExploitRaisesIt(t *testing.T) {
	l := newLab(t)
	var searched []string
	l.feed.searched = &searched
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	c := l.check(noon)
	if len(c.Changed) != 1 || c.Changed[0].Urgency != assess.Soon || len(searched) != 1 {
		t.Fatalf("got %+v, searched %q", c.Changed, searched)
	}
	l.feed.known = map[string]assess.Exploit{"CVE-2031-1001": assess.Confirmed}
	if c := l.check(noon.Add(time.Hour)); len(c.Changed) != 1 || c.Changed[0].Urgency != assess.Urgent || c.Changed[0].Exploit != assess.Confirmed {
		t.Errorf("with attacks seen: %+v", c.Changed)
	}
}

// F8: a thousand kernel faults are one line, apart from those that can be exploited.
func TestKernelFaultsAreOneLine(t *testing.T) {
	l := newLab(t)
	for _, n := range []string{"1", "2", "3"} {
		r := about("CVE-2031-200"+n, "Linux", day24, "")
		r.CVEMetadata.AssignerShortName = "Linux"
		r.Containers.CNA.Affected[0].Versions = []cve.Version{{Version: "6.18.6" + n, Status: "unaffected", LessThanOrEqual: "6.18.*", VersionType: "semver"}}
		l.feed.records = append(l.feed.records, r)
	}
	l.feed.known = map[string]assess.Exploit{"CVE-2031-2003": assess.Claimed}
	node := inventory("node", "", "1")
	node.Kernel = &collect.Kernel{Version: "6.18.61"}
	node.Packages = []collect.Package{{Type: "kernel", Name: "linux", Version: "6.18.61"}}
	l.sys["web"] = []Found{{Inventory: node}}
	c := l.check(noon)
	l.expect("the one with an exploit", c.Changed, "CVE-2031-2003 node affected")
	if len(c.Kernels) != 1 || !strings.Contains(c.Kernels[0], "2 of the 3 kernel faults published or updated since ") || !strings.Contains(c.Kernels[0], "fixed. 6.18.63 has every fix") {
		t.Errorf("kernels: %q", c.Kernels)
	}
}

// UAT 1.23: as many as came out on 2026-11-30, on three nodes with two kernels between them.
func TestAThousandKernelFaults(t *testing.T) {
	const faults, inDrivers = 1261, 400
	l := newLab(t)
	for n := range faults {
		r := about(fmt.Sprintf("CVE-2031-%d", 20000+n), "Linux", day24, "")
		r.CVEMetadata.AssignerShortName = "Linux"
		r.Containers.CNA.Affected[0].Versions = []cve.Version{{Version: "6.18.68", Status: "unaffected", LessThanOrEqual: "6.18.*", VersionType: "semver"}}
		r.Containers.CNA.Affected[0].ProgramFiles = []string{"mm/slub.c"}
		if n < inDrivers {
			r.Containers.CNA.Affected[0].ProgramFiles = []string{"drivers/gpu/drm/amd/display/dc/core.c"}
		}
		l.feed.records = append(l.feed.records, r)
	}
	l.feed.known = map[string]assess.Exploit{"CVE-2031-20000": assess.Likely, "CVE-2031-21000": assess.Likely} // one in a driver
	l.sys["web"] = nil
	for name, version := range map[string]string{"one": "6.18.61", "two": "6.18.61", "three": "6.18.60"} {
		node := inventory(name, "", "1")
		node.Kernel = &collect.Kernel{Version: version, Modules: map[string]collect.Use{"drivers/gpu/drm/amd": collect.NoHardware}}
		node.Packages = []collect.Package{{Type: "kernel", Name: "linux", Version: version}}
		l.sys["web"] = append(l.sys["web"], Found{Inventory: node})
	}
	c := l.check(noon)
	if len(c.Kernels) != 2 || !strings.Contains(strings.Join(c.Kernels, "\n"), fmt.Sprintf("%d of the %d kernel faults published or updated since", faults-inDrivers, faults)) {
		t.Errorf("kernels: %q", c.Kernels)
	}
	asked := map[string]int{}
	for _, in := range l.model.asked {
		for _, id := range []string{"CVE-2031-20000", "CVE-2031-21000"} {
			if strings.Contains(in, id) {
				asked[id]++
			}
		}
	}
	if len(l.model.asked) > 8 || asked["CVE-2031-21000"] == 0 {
		t.Errorf("it took %d calls: %v", len(l.model.asked), asked)
	}
}

// UAT 1.21: what others rate it isn't asked.
func TestRatingsDontDecide(t *testing.T) {
	l := newLab(t)
	for id, score := range map[string]string{"CVE-2031-1001": `{"baseScore":2.1,"baseSeverity":"LOW"}`, "CVE-2031-1002": "", "CVE-2031-1003": `{"baseScore":9.8,"baseSeverity":"CRITICAL"}`} {
		r := about(id, "nginx", day24, "")
		if score != "" {
			r.Containers.CNA.Metrics = []map[string]json.RawMessage{{"cvssV3_1": json.RawMessage(score)}}
		}
		l.feed.records = append(l.feed.records, r)
	}
	l.expect("all of them", l.check(noon).Changed, "CVE-2031-1001 web affected", "CVE-2031-1002 web affected", "CVE-2031-1003 web affected")
}

// UAT 1.19: the CVE list and the project both have it, so it's one entry that names each.
func TestTwoSourcesAreOneEntry(t *testing.T) {
	l := newLab(t)
	l.projects = []match.Project{{Repo: "acme/shop", Names: []string{"nginx"}}}
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.feed.notices = []investigate.Notice{notice("GHSA-2222-2222-2222", "CVE-2031-1001", "acme/shop", "", day24)}
	l.feed.fixes = map[string][]investigate.Fix{"CVE-2031-1001": {{Release: "debian 13", Package: "nginx", Status: investigate.Unfixed, From: investigate.Source{Name: "Debian", Trust: assess.Distribution}}}}
	l.expect("once", l.check(noon).Changed, "CVE-2031-1001 web affected")
	for _, from := range []string{"cve-record", "Debian"} {
		if !strings.Contains(l.model.asked[0], from) {
			t.Errorf("it wasn't told what %s says", from)
		}
	}
}

// Systems with the same packages share a verdict, except when it's safe for a reason that
// only one of them has.
func TestASharedAllClearNeedsASharedReason(t *testing.T) {
	two := func() []Found {
		a, b := inventory("a", "debian 13", "1.26.3-3"), inventory("b", "debian 13", "1.26.3-3")
		a.Context = append(a.Context, assess.Fact{Kind: "exposure", Text: "routes into the cluster lead to it (1)"}, assess.Fact{Kind: "command", Text: "nginx --no-http3"})
		return []Found{{Inventory: b}, {Inventory: a}}
	}
	clear := func(from string) func(string) string {
		return func(in string) string {
			if !strings.Contains(in, "no-http3") {
				return says("affected", "none", "", in)
			}
			return allClear(from, in)
		}
	}
	l := newLab(t)
	l.sys["lab"] = two()
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.model.answer = clear("command")
	l.expect("by its own settings", l.check(noon, "lab").Changed, "CVE-2031-1001 a not_affected", "CVE-2031-1001 b affected")

	l = newLab(t)
	l.sys["lab"] = two()
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.model.answer = clear("package")
	l.expect("by its version", l.check(noon, "lab").Changed, "CVE-2031-1001 a not_affected", "CVE-2031-1001 b not_affected")
	if len(l.model.asked) != 1 || !strings.Contains(l.model.asked[0], "routes into") {
		t.Errorf("the one that's easiest to reach should speak for both, in %d calls", len(l.model.asked))
	}
}

// One fault in fifty containers of a dozen versions is one upgrade, so it's one assessment.
func TestTheSameSoftwareIsAssessedOnce(t *testing.T) {
	versions := func() []Found {
		var out []Found
		for _, v := range []string{"1.24.1", "1.26.3", "1.28.0"} {
			i := inventory("v"+v, "debian 13", v)
			if v == "1.26.3" {
				i.Context = append(i.Context, assess.Fact{Kind: "exposure", Text: "routes into the cluster lead to it (1)"})
			}
			out = append(out, Found{Inventory: i})
		}
		return out
	}
	l := newLab(t)
	l.sys["lab"] = versions()
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.expect("affected", l.check(noon, "lab").Changed, "CVE-2031-1001 v1.24.1 affected", "CVE-2031-1001 v1.26.3 affected", "CVE-2031-1001 v1.28.0 affected")
	if len(l.model.asked) != 2 || !strings.Contains(l.model.asked[0], "1.26.3") {
		t.Errorf("%d calls, the first about %s", len(l.model.asked), l.model.asked[0])
	}
	story, err := l.st.Story(context.Background(), "CVE-2031-1001")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range story {
		if passed := strings.Contains(string(v.Detail), `"like":"v1.26.3"`); passed == (v.System == "v1.26.3") {
			t.Errorf("%s: %s", v.System, v.Detail)
		}
	}

	l = newLab(t)
	l.sys["lab"] = versions()
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.model.answer = func(in string) string {
		if strings.Contains(in, "nginx 1.26.3") {
			return allClear("package", in)
		}
		return says("affected", "none", "", in)
	}
	l.expect("an all-clear isn't passed on", l.check(noon, "lab").Changed, "CVE-2031-1001 v1.24.1 affected", "CVE-2031-1001 v1.26.3 not_affected", "CVE-2031-1001 v1.28.0 affected")
}

func TestWhatElseIsPassedOn(t *testing.T) {
	with := func(reach int, related ...string) *group {
		g := &group{reach: reach, facts: [][]assess.Fact{{{Kind: "package", Text: "krb5-libs 1"}, {Kind: "command", Text: "serve"}, {Kind: "exposure", Text: "listens on 0.0.0.0:80/TCP"}}}}
		if related != nil {
			g.facts[0] = append(g.facts[0], assess.Fact{Kind: assess.RelatedPackages, Text: `Of the 9 packages on this system, only these come from the source package krb5 or have "krb" in their name: ` + strings.Join(related, ", ") + ". Programs"})
		}
		return g
	}
	quoting := func(v assess.Verdict, missing bool, from string) Verdict {
		return Verdict{Verdict: v, Unlikely: missing, Evidence: []Evidence{{From: from}}}
	}
	libs, newer, server := with(1, "krb5-conf 1", "krb5-libs 1"), with(0, "krb5-conf 1", "krb5-libs 2"), with(0, "krb5-conf 1", "krb5-libs 1", "krb5-server 1")
	for _, tt := range []struct {
		name  string
		v     Verdict
		other *group
		want  bool
	}{
		{"affected", quoting(assess.Affected, false, "package"), server, true},
		{"inconclusive", quoting(assess.NotSure, false, "package"), server, true},
		{"not affected", quoting(assess.NotAffected, false, "package"), newer, false},
		{"other software", quoting(assess.Unrelated, false, "package"), server, true},
		{"a missing part, with the same packages", quoting(assess.NotSure, true, assess.RelatedPackages), newer, true},
		{"a missing part, which this one has", quoting(assess.NotSure, true, assess.RelatedPackages), server, false},
		{"an option that's off, which says nothing about this one", Verdict{Verdict: assess.NotSure, Unlikely: true, Evidence: []Evidence{{About: "used", From: "command"}}}, newer, false},
		{"a missing part, whoever can reach it", Verdict{Verdict: assess.NotSure, Unlikely: true, Evidence: []Evidence{{About: "present", From: "package"}, {About: "exposed", From: "exposure"}}}, newer, true},
		{"a missing part, where nobody knows", quoting(assess.NotSure, true, assess.RelatedPackages), with(0), false},
	} {
		if got := tt.v.holdsFor(libs, tt.other); got != tt.want {
			t.Errorf("%s: got %t", tt.name, got)
		}
	}
}

// The list is written in collect, so a change of words there must not make every system alike.
func TestPartsReadsTheRealList(t *testing.T) {
	var got []string
	for _, p := range [][]collect.Package{
		{{Type: "deb", Name: "perl-base", Source: "perl", Version: "1"}},
		{{Type: "deb", Name: "perl-base", Source: "perl", Version: "2"}, {Type: "deb", Name: "perl", Version: "2"}},
	} {
		for range 2 { // few with the word in their name, then too many to list
			i := collect.Inventory{OS: "debian 13", Packages: p}
			got = append(got, parts(&group{facts: [][]assess.Fact{i.Facts(func(p collect.Package) bool { return p.Named("perl") })}}))
			for n := range 70 {
				p = append(slices.Clone(p), collect.Package{Type: "deb", Name: fmt.Sprintf("libx%d-perl", n), Version: "1"})
			}
		}
	}
	if want := []string{"perl-base", "perl-base", "perl perl-base", "perl perl-base"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestANewSystemStartsAfresh(t *testing.T) {
	l := newLab(t)
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", 5*day24, ""), about("CVE-2031-1002", "nginx", 12*day24, "")}
	l.check(noon.Add(-20 * day24))
	l.sys["db"] = []Found{{Inventory: inventory("db", "debian 13", "1.26.3-3")}}
	c := l.check(noon, "web", "db")
	l.expect("added today, so it's looked at for a week back", c.Changed, "CVE-2031-1001 db affected", "CVE-2031-1001 web affected", "CVE-2031-1002 web affected")
}

// A block that's put in or taken out matters as much as another version.
func TestABlockedModule(t *testing.T) {
	l := newLab(t)
	r := about("CVE-2031-2001", "Linux", day24, "")
	r.CVEMetadata.AssignerShortName = "Linux"
	r.Containers.CNA.Affected[0].ProgramFiles = []string{"net/tls/tls_sw.c"}
	l.feed.records, l.feed.known = []cve.Record{r}, map[string]assess.Exploit{"CVE-2031-2001": assess.Likely}
	use := func(u collect.Use, refused ...string) {
		i := inventory("node", "", "1")
		i.Kernel = &collect.Kernel{Version: "6.18.33", Modules: map[string]collect.Use{"net/tls": u}, Refused: refused}
		i.Packages = []collect.Package{{Type: "kernel", Name: "linux", Version: "6.18.33"}}
		l.sys["web"] = []Found{{Inventory: i}}
	}
	use(collect.Loadable)
	l.expect("at first", l.check(noon).Changed, "CVE-2031-2001 node affected")
	use(collect.Refused, "tls")
	c := l.check(noon.Add(30 * day24)) // long after it was news
	l.expect("blocked", c.Changed, "CVE-2031-2001 node not_affected")
	if len(c.Changed) == 1 && !strings.Contains(string(c.Changed[0].Detail), "would be affected if it were started without that setting") {
		t.Errorf("it doesn't say what it rests on: %s", c.Changed[0].Detail)
	}
	l.expect("the same again", l.check(noon.Add(31*day24)).Changed)
	use(collect.Loadable)
	l.expect("the block was taken out", l.check(noon.Add(32*day24)).Changed, "CVE-2031-2001 node affected")
}

func TestOnlyAPrivateNetworkIsntUrgent(t *testing.T) {
	exposure := func(texts ...string) []assess.Fact {
		var out []assess.Fact
		for _, s := range texts {
			out = append(out, assess.Fact{Kind: "exposure", Text: s})
		}
		return out
	}
	home, www := "routes into the cluster lead to it (1), at a private address, so "+collect.FromItsNetwork+". A tunnel could", "routes into the cluster lead to it (1), at a public address, so "+collect.FromTheInternet
	unsure := "routes into the cluster lead to it (1), so it can be reached from outside the cluster. Whether"
	for _, tt := range []struct {
		name string
		all  [][]assess.Fact
		want bool
	}{
		{"a route at home", [][]assess.Fact{exposure(home, "no network policy applies")}, true},
		{"a private LoadBalancer", [][]assess.Fact{exposure("a LoadBalancer Service leads to it, at a private address")}, true},
		{"one with a public address too", [][]assess.Fact{exposure("a LoadBalancer Service leads to it, at a private address and a public address")}, false},
		{"from the internet", [][]assess.Fact{exposure(www)}, false},
		{"nobody knows", [][]assess.Fact{exposure(unsure)}, false},
		{"home and who knows", [][]assess.Fact{exposure(home, unsure)}, false},
		{"another system is on the internet", [][]assess.Fact{exposure(home), exposure(www)}, false},
		{"a machine with a port open", [][]assess.Fact{exposure("listens on 0.0.0.0:22/TCP. A firewall may still be in the way")}, false},
		{"nothing said", [][]assess.Fact{exposure()}, false},
	} {
		if got := onlyPrivate(tt.all); got != tt.want {
			t.Errorf("%s: got %t", tt.name, got)
		}
	}
	if reach(exposure(www)) <= reach(exposure(home, "a LoadBalancer Service leads to it, at a private address")) {
		t.Error("the one on the internet should be assessed first")
	}
}

// notice makes an advisory by a project about its own program.
func notice(id, number, repo, fixed string, before time.Duration) investigate.Notice {
	r := about(id, "shop", before, fixed)
	r.Containers.CNA.References = []cve.Reference{{URL: "https://github.com/" + repo + "/security/advisories/" + id}}
	return investigate.Notice{CVE: number, Repo: repo, Record: r}
}

func TestAdvisoriesWithNoNumber(t *testing.T) {
	l := newLab(t)
	l.projects = []match.Project{{Repo: "acme/shop", Names: []string{"shop-api", "shop-web"}}}
	run := func(system, image, version string) {
		l.sys["web"] = append(l.sys["web"], Found{Inventory: collect.Inventory{Name: system, Packages: []collect.Package{{Type: "container image", Name: image, Version: version}}}})
	}
	run("api", "shop-api", "v1.1.0")
	run("front", "shop-web", "v1.1.0")
	run("other", "nginx", "1.29")
	const old, fixed, linked = "GHSA-2222-2222-2222", "GHSA-3333-3333-3333", "GHSA-4444-4444-4444"
	l.feed.notices = []investigate.Notice{
		notice(old, "", "acme/shop", "1.2.0", 400*day24), // long before the first check
		notice(fixed, "", "acme/shop", "1.1.0", day24),
		notice(linked, "CVE-2031-3001", "acme/shop", "1.2.0", day24),
	}
	// the record calls it something else, so only the project knows
	l.feed.records = []cve.Record{l.feed.notices[0].Record, l.feed.notices[1].Record, about("CVE-2031-3001", "Commerce Suite", day24, "")}
	c := l.check(noon)
	l.expect("at first", c.Changed, "CVE-2031-3001 api affected", "CVE-2031-3001 front affected", old+" api affected", old+" front affected")
	if c.Dropped != 1 {
		t.Errorf("%d dropped for being fixed", c.Dropped)
	}
	calls := 0
	for _, in := range l.model.asked {
		if strings.Contains(in, old) {
			calls++
		}
	}
	if calls != 2 { // before the web is searched and after
		t.Errorf("two images of one project took %d calls", calls)
	}
	for _, v := range c.Changed {
		if v.CVE == old && (v.Software != "shop" || !strings.Contains(string(v.Detail), "https://github.com/acme/shop/security/advisories/"+old)) {
			t.Errorf("got %s: %s", v.Software, v.Detail)
		}
	}
	l.expect("the same again", l.check(noon.Add(day24)).Changed)

	// it gets a number, so that takes over
	l.feed.notices[0].CVE = "CVE-2030-9"
	l.feed.standing = map[string]string{old: "CVE-2030-9"}
	l.feed.records = append(l.feed.records, about("CVE-2030-9", "Commerce Suite", 400*day24, ""))
	c = l.check(noon.Add(2 * day24))
	l.expect("it has a number", c.Changed, "CVE-2030-9 api affected", "CVE-2030-9 front affected", old+" api gone", old+" front gone")
	l.expect("after that", l.check(noon.Add(3*day24)).Changed)
}

func TestAnAdvisoryThatWasWithdrawn(t *testing.T) {
	l := newLab(t)
	l.projects = []match.Project{{Repo: "acme/shop", Names: []string{"nginx"}}}
	const id = "GHSA-2222-2222-2222"
	l.feed.notices = []investigate.Notice{notice(id, "", "acme/shop", "", day24)}
	l.feed.records = []cve.Record{l.feed.notices[0].Record}
	l.expect("at first", l.check(noon).Changed, id+" web affected")
	l.feed.notices[0].Withdrawn = true
	l.feed.standing = map[string]string{id: "gone"}
	l.expect("withdrawn", l.check(noon.Add(day24)).Changed, id+" web gone")
}

// Prometheus has Alertmanager's code in it but not its server. That's no alert and no all-clear.
func TestAProgramThatsOnlyALibraryHere(t *testing.T) {
	l := newLab(t)
	l.projects = []match.Project{{Repo: "acme/shop", Names: []string{"shop"}}}
	module := collect.Package{Type: "golang", Name: "github.com/acme/shop", Version: "v1.1.0"}
	l.sys["web"] = []Found{
		{Inventory: collect.Inventory{Name: "shop", Packages: []collect.Package{module, {Type: "container image", Name: "shop", Version: "v1.1.0"}}}},
		{Inventory: collect.Inventory{Name: "other", Packages: []collect.Package{module, {Type: "container image", Name: "other", Version: "v7"}}}},
	}
	n := notice("GHSA-2222-2222-2222", "", "acme/shop", "1.2.0", day24)
	n.Record.Containers.CNA.Affected[0].Product, n.Record.Containers.CNA.Affected[0].CollectionURL = "github.com/acme/shop", "Go"
	l.feed.notices, l.feed.records = []investigate.Notice{n}, []cve.Record{n.Record}
	l.check(noon)
	with := 0
	for _, in := range l.model.asked {
		library := strings.Contains(in, "Only its code as a library is, built into another project's program: github.com/acme/shop")
		if program := strings.Contains(in, "container image"); library == program {
			t.Errorf("the program %t, only a library %t:\n%s", program, library, in)
		}
		if library {
			with++
		}
	}
	if with == 0 {
		t.Error("it's never said")
	}
}

func TestWhatRestsOnALibrary(t *testing.T) {
	answer := func(question, says, from, text string) []assess.Answer {
		return []assess.Answer{{Question: question, Answer: says, Quotes: []assess.Quote{{From: from, Text: text}}}}
	}
	const hint = "Only its code as a library is, built into another"
	for _, tt := range []struct {
		name    string
		verdict assess.Verdict
		answers []assess.Answer
		want    assess.Urgency
	}{
		{"it doesn't run", assess.NotSure, answer("used", "not_sure", assess.RelatedPackages, hint), assess.Later},
		{"it isn't there", assess.NotSure, answer("present", "no", assess.RelatedPackages, hint), assess.Later},
		{"the library is what's faulty", assess.Affected, answer("used", "not_sure", assess.RelatedPackages, hint), assess.Soon},
		{"it's used all the same", assess.NotSure, answer("used", "yes", assess.RelatedPackages, hint), assess.Soon},
		{"inconclusive for another reason", assess.NotSure, answer("used", "not_sure", "command", hint), assess.Soon},
		{"another list", assess.NotSure, answer("used", "not_sure", assess.RelatedPackages, "Of the 9 packages"), assess.Soon},
	} {
		g := &group{facts: [][]assess.Fact{nil}}
		a := assess.Assessment{Verdict: tt.verdict, Gains: "control", Answers: tt.answers}
		if got := g.verdict(a, assess.NoneKnown); got.Urgency != tt.want || got.Verdict != tt.verdict {
			t.Errorf("%s: got %s, %s", tt.name, got.Verdict, got.Urgency)
		}
		if got := g.verdict(a, assess.Likely); got.Urgency == assess.Later {
			t.Errorf("%s: an exploit changes nothing", tt.name)
		}
	}
}

// One that wasn't sure before closes by itself, once code can tell that it's fixed.
func TestAnOldAdvisoryIsSettled(t *testing.T) {
	l := newLab(t)
	l.projects = []match.Project{{Repo: "acme/shop", Names: []string{"shop"}}}
	module := collect.Package{Type: "golang", Name: "github.com/acme/shop/v3", Version: "sha-123"}
	system := func(version string) {
		module.Version = version
		l.sys["web"] = []Found{{Inventory: collect.Inventory{Name: "api", Packages: []collect.Package{{Type: "container image", Name: "shop", Version: "v3.6.6"}, module}}}}
	}
	const id = "GHSA-2222-2222-2222"
	l.feed.notices = []investigate.Notice{notice(id, "", "acme/shop", "2.5.0", 900*day24)}
	l.feed.records = []cve.Record{l.feed.notices[0].Record}
	system("v3.0.0-20220411220226-7b82a4e95df4") // the number says nothing
	l.expect("when it can't tell", l.check(noon).Changed, id+" api affected")
	system("v3.6.6+dirty")
	asked := len(l.model.asked)
	c := l.check(noon.Add(day24))
	l.expect("when it can", c.Changed, id+" api not_affected")
	if len(l.model.asked) != asked || !strings.Contains(string(c.Changed[0].Detail), "has every fix that acme/shop lists") {
		t.Errorf("%d more calls, %s", len(l.model.asked)-asked, c.Changed[0].Detail)
	}
	l.expect("the same again", l.check(noon.Add(2*day24)).Changed)
}

// Better rules have to reach what's open already, without passing an improvement off as news.
func TestWhenTheRulesChange(t *testing.T) {
	l := newLab(t)
	l.limit = 10_000
	var ids []string
	for i := range revisited + 5 {
		ids = append(ids, fmt.Sprintf("CVE-2031-%d", 2000+i))
		l.feed.records = append(l.feed.records, about(ids[i], "nginx", day24, ""))
	}
	sure := func(in string) string { return says("affected", "none", "", in) }
	l.model.answer = sure
	l.check(noon)
	before := func(id, rules string) { // as if an older smm had judged it
		t.Helper()
		known, err := l.st.CVEs(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		c := known[id]
		c.Rules = rules
		if _, err := l.st.Save(t.Context(), c, nil, noon); err != nil {
			t.Fatal(err)
		}
	}
	calls := func(at time.Time) (int, Checked) {
		was := len(l.model.asked)
		c := l.check(at)
		return len(l.model.asked) - was, c
	}
	if n, _ := calls(noon.Add(time.Hour)); n != 0 {
		t.Errorf("with the same rules there were %d calls", n)
	}
	for _, id := range ids {
		before(id, "1-old")
	}
	l.model.answer = func(in string) string { // less sure than before
		if strings.Contains(in, ids[0]) {
			return allClear("package", in)
		}
		return says("not_sure", "none", "", in)
	}
	first, c := calls(noon.Add(2 * time.Hour))
	if len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], "5 open vulnerabilities still to be judged") {
		t.Errorf("what's left isn't said: %q", c.Gaps)
	}
	if first == 0 || len(c.Changed) != 0 {
		t.Errorf("%d calls and what got better is news: %v", first, said(c.Changed))
	}
	second, c := calls(noon.Add(3 * time.Hour))
	if second == 0 || second >= first || len(c.Changed) != 0 {
		t.Errorf("the rest took %d calls after %d, %v", second, first, said(c.Changed))
	}
	if n, _ := calls(noon.Add(4 * time.Hour)); n != 0 {
		t.Errorf("once they're done there were %d more calls", n)
	}
	now, _ := l.st.Current(t.Context())
	for _, v := range now {
		if v.Verdict == assess.Affected {
			t.Errorf("%s was left as it was", v.CVE)
		}
	}
	// what turns out to be worse is news
	before(ids[7], "1-old")
	l.model.answer = sure
	_, c = calls(noon.Add(5 * time.Hour))
	l.expect("worse", c.Changed, ids[7]+" web affected")

	// half of the day's calls are kept for what's new. What has to wait keeps its verdict and
	// that's said: once it wasn't and nobody could tell that nothing had happened
	before(ids[8], "1-old")
	used, err := l.st.Used(t.Context(), time.Now())
	if err != nil || used == 0 {
		t.Fatal(used, err)
	}
	l.limit = used + 10
	n, c := calls(noon.Add(6 * time.Hour))
	if n != 0 || len(c.Pending) != 0 || len(c.Changed) != 0 || len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], "1 open vulnerability still to be judged") || !strings.Contains(c.Gaps[0], " have been used") {
		t.Errorf("with over half used: %d calls, pending %v, changed %v, gaps %q", n, c.Pending, said(c.Changed), c.Gaps)
	}
	// nor may it go unsaid when Claude itself refuses
	l.limit = 0
	l.model.answer = func(string) string { return "" }
	if _, c := calls(noon.Add(6*time.Hour + time.Minute)); len(c.Pending) != 0 || len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], "1 open vulnerability couldn't be judged by the newer rules: usage limit reached") {
		t.Errorf("when Claude refuses: pending %v, gaps %q", c.Pending, c.Gaps)
	}
	l.model.answer = sure
	if n, c := calls(noon.Add(7 * time.Hour)); n == 0 || c.Asked < n || len(c.Gaps) != 0 { // with no limit at all
		t.Error("it wasn't tried again")
	}
}

// "Not affected, as it's off" is only true while it's off.
func TestAnOptionThatsTurnedOn(t *testing.T) {
	l := newLab(t)
	system := func(stamp, says string) {
		l.sys["web"] = []Found{{Inventory: collect.Inventory{Name: "argo", Settings: stamp, Packages: []collect.Package{{Type: "container image", Name: "argocd", Version: "v3"}, {Type: "deb", Name: "curl", Version: "8"}},
			Context: []assess.Fact{{Kind: "setting", Text: says}}}}}
	}
	l.feed.records = []cve.Record{about("CVE-2031-4001", "argocd", day24, ""), about("CVE-2031-4002", "curl", day24, "")}
	l.model.answer = func(in string) string {
		if strings.Contains(in, "badge is false") {
			return allClear("setting", in)
		}
		return says("affected", "none", "", in)
	}
	system("aaaa", "badge is false")
	l.expect("while it's off", l.check(noon).Changed, "CVE-2031-4001 argo not_affected", "CVE-2031-4002 argo not_affected")
	asked := len(l.model.asked)
	l.expect("the same again", l.check(noon.Add(day24)).Changed)
	if len(l.model.asked) != asked {
		t.Errorf("%d more calls for the same settings", len(l.model.asked)-asked)
	}
	system("bbbb", "badge is true")
	c := l.check(noon.Add(40 * day24))                                 // long after it was news
	l.expect("once it's on", c.Changed, "CVE-2031-4001 argo affected") // curl doesn't depend on it
	system("aaaa", "badge is false")
	l.expect("and off again", l.check(noon.Add(41*day24)).Changed, "CVE-2031-4001 argo not_affected")
}
