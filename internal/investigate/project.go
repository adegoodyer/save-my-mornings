package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// Notice is an advisory on GitHub, as a record.
type Notice struct {
	CVE       string // its number, if it was given one
	Repo      string // the project that published it, empty for GitHub's own list
	Record    cve.Record
	Withdrawn bool
	Listed    time.Time // when it could first be read. GitHub reviews some long after they're published
}

// Libraries are the packages it says are affected.
func (a Notice) Libraries() []match.Library {
	var out []match.Library
	for _, p := range a.Record.Containers.CNA.Affected {
		if l := (match.Library{Ecosystem: p.CollectionURL, Name: p.Product}); l.Ecosystem != "" && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// ID is its GitHub number.
func (a Notice) ID() string { return a.Record.CVEMetadata.CVEID }

const (
	github = "https://api.github.com/"
	// most is as many advisories as one page gives
	most = 100
)

// published is what GitHub's API says about one. A project's page and GitHub's own list differ
// in how they give the fix.
type published struct {
	ID          string `json:"ghsa_id"`
	CVE         string `json:"cve_id"`
	URL         string `json:"html_url"`
	Summary     string
	Description string
	Severity    string
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	ReviewedAt  string `json:"github_reviewed_at"`
	WithdrawnAt string `json:"withdrawn_at"`
	State       string
	Affected    []struct {
		Package struct{ Ecosystem, Name string }
		Range   string `json:"vulnerable_version_range"`
		Patched string `json:"patched_versions"`
		First   string `json:"first_patched_version"`
	} `json:"vulnerabilities"`
	CVSS struct {
		Score  float64
		Vector string `json:"vector_string"`
	}
}

// registryNames are what GitHub calls the registries, with what OSV does.
var registryNames = map[string]string{
	"go": "Go", "npm": "npm", "pip": "PyPI", "rust": "crates.io", "nuget": "NuGet", "rubygems": "RubyGems", "composer": "Packagist", "maven": "Maven",
}

// record turns it into the form that everything else is in.
func (p published) record(repo string) Notice {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.State, r.CVEMetadata.AssignerShortName = p.ID, "PUBLISHED", "GitHub"
	r.CVEMetadata.DatePublished, r.CVEMetadata.DateUpdated = p.PublishedAt, p.UpdatedAt
	owner, name, _ := strings.Cut(repo, "/")
	// ranges are typed by hand and not all can be read, so they're also given as they are
	var said []string
	var affected []cve.Affected
	for _, a := range p.Affected {
		product := a.Package.Name
		if product == "" {
			product = name
		}
		patched := strings.TrimSpace(a.Patched)
		if patched == "" {
			patched = a.First
		}
		line := "Affected, in the project's own words: " + product + " " + a.Range
		if patched != "" {
			line += ". Fixed in " + patched
		}
		if !slices.Contains(said, line) {
			said = append(said, line)
		}
		ranges := versions(a.Range, patched)
		for _, f := range strings.FieldsFunc(patched, func(r rune) bool { return r == ',' || r == ' ' || r == '|' }) {
			ranges = append(ranges, cve.Version{Version: f, Status: "unaffected"})
		}
		affected = append(affected, cve.Affected{Vendor: owner, Product: product, CollectionURL: registryNames[strings.ToLower(a.Package.Ecosystem)], Versions: ranges})
	}
	if p.Severity != "" && p.CVSS.Score == 0 {
		said = append(said, "Rated "+p.Severity)
	}
	r.Containers.CNA = cve.Container{
		Title: strings.TrimSpace(p.Summary), Affected: affected, References: []cve.Reference{{URL: p.URL, Tags: []string{"vendor-advisory"}}},
		Descriptions: []struct{ Lang, Value string }{{"en", strings.TrimSpace(strings.ToValidUTF8(cut(p.Description, maxAdvisory), "") + "\n" + strings.Join(said, "\n"))}},
	}
	if p.CVSS.Score > 0 {
		score, _ := json.Marshal(map[string]any{"baseScore": p.CVSS.Score, "vectorString": p.CVSS.Vector})
		r.Containers.CNA.Metrics = []map[string]json.RawMessage{{"cvss": score}}
	}
	listed := r.Published()
	if at, err := time.Parse(time.RFC3339, p.ReviewedAt); err == nil && at.After(listed) {
		listed = at
	}
	return Notice{CVE: p.CVE, Repo: repo, Record: r, Listed: listed, Withdrawn: p.WithdrawnAt != "" || p.State != "" && p.State != "published"}
}

var (
	bound = regexp.MustCompile(`(>=|<=|>|<|=)?\s*v?(\d[\w.+-]*)`)
	plain = regexp.MustCompile(`^v?\d[\w.+-]*$`)
	// listing is a range with nothing in it but versions: "all before 2.0" has more
	listing = regexp.MustCompile(`^(\s*(>=|<=|>|<|=)?\s*v?\d[\w.+-]*\s*(,|\|\||$))+$`)
)

// versions reads a range such as ">= 3.0.0, < 3.4.19 || >= 3.5.0, < 3.5.13". One that says
// more than that is kept as it is, so that nothing is taken for fixed by a guess.
func versions(said, patched string) []cve.Version {
	var out []cve.Version
	if listing.MatchString(said) {
		for _, m := range bound.FindAllStringSubmatch(said, -1) {
			op, v := m[1], m[2]
			last := len(out) - 1
			open := last >= 0 && out[last].LessThan == "" && out[last].LessThanOrEqual == "" && out[last].VersionType == "from"
			switch op {
			case ">=", ">":
				out = append(out, cve.Version{Version: v, Status: "affected", VersionType: "from"})
			case "<", "<=":
				if !open {
					out = append(out, cve.Version{Version: "0", Status: "affected"})
					last++
				}
				if op == "<" {
					out[last].LessThan = v
				} else {
					out[last].LessThanOrEqual = v
				}
			default:
				out = append(out, cve.Version{Version: v, Status: "affected"})
			}
		}
	}
	if len(out) == 0 {
		out = []cve.Version{{Version: strings.TrimSpace(said), Status: "affected"}}
	}
	for i := range out {
		out[i].VersionType = ""
	}
	// "up to 0.62.0, fixed in 0.63.0" says what "before 0.63.0" does
	if len(out) == 1 && out[0].LessThan == "" && plain.MatchString(patched) {
		out[0].LessThan, out[0].LessThanOrEqual = strings.TrimPrefix(patched, "v"), ""
	}
	return out
}

var repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)

// Project gives what a project has published, the newest first. The name it has now comes with
// them, as projects move.
func (b Builder) Project(ctx context.Context, repo string) ([]Notice, error) {
	if !repoName.MatchString(repo) {
		return nil, fmt.Errorf("%q isn't a project on GitHub, such as argoproj/argo-cd", repo)
	}
	all, err := remember(ctx, b.Web, fmt.Sprintf("%srepos/%s/security-advisories?state=published&sort=published&direction=desc&per_page=%d", github, repo, most), maxPage, func(raw []byte) ([]published, error) {
		var v []published
		if json.Unmarshal(raw, &v) != nil {
			return nil, errOtherList
		}
		return v, nil
	})
	var out []Notice
	for _, p := range all {
		a := p.record(repo)
		if now := a.Record.Repo(); now != "" {
			a.Repo = now
		}
		out = append(out, a)
	}
	return out, err
}

// Advisories gives what the followed projects have ever published and what GitHub
// has published since a day. Those are about libraries. It also gives those that GitHub reviewed
// since the last check but dates from before. It says what couldn't be read too.
func (b Builder) Advisories(ctx context.Context, since, last, now time.Time) (out []Notice, gaps []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	read := func(what string, get func() ([]Notice, error)) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			found, err := get()
			mu.Lock()
			defer mu.Unlock()
			out = append(out, found...)
			if err != nil {
				gaps = append(gaps, fmt.Sprintf("%s couldn't be read: %v", what, err))
			}
		})
	}
	for _, p := range b.Projects {
		read("the advisories of "+p.Repo, func() ([]Notice, error) {
			found, err := b.Project(ctx, p.Repo)
			for i := range found {
				found[i].Repo = p.Repo // the name it's followed by
			}
			if errors.Is(err, errNotFound) {
				err = errors.New("there's no such project on GitHub any more")
			}
			return found, err
		})
	}
	const part = 3 * oneDay
	for d := since.UTC().Truncate(oneDay); !d.After(now); d = d.Add(part) {
		read("GitHub's list of advisories from "+d.Format(time.DateOnly), func() ([]Notice, error) { return b.reviewedIn(ctx, "published", d, part) })
	}
	// a few days more than needed, in case GitHub couldn't be read the last time
	if early := now.Add(-part); early.Before(last) {
		last = early
	}
	if last.Before(since) {
		last = since
	}
	last = last.UTC().Truncate(oneDay)
	for d := last; !d.After(now); d = d.Add(part) {
		read("GitHub's list of advisories reviewed from "+d.Format(time.DateOnly), func() ([]Notice, error) {
			found, err := b.reviewedIn(ctx, "updated", d, part)
			return slices.DeleteFunc(found, func(n Notice) bool { return n.Listed.Before(last) }), err // only edited
		})
	}
	wg.Wait()
	slices.SortFunc(out, func(a, b Notice) int { return strings.Compare(a.ID()+a.Repo, b.ID()+b.Repo) })
	out = slices.CompactFunc(out, func(a, b Notice) bool { return a.ID() == b.ID() && a.Repo == b.Repo })
	slices.Sort(gaps)
	return out, gaps
}

const oneDay = 24 * time.Hour

// reviewedIn reads GitHub's own list for some time, by when each was published or updated. It
// gives a hundred at most, so a busy stretch is read a part at a time.
func (b Builder) reviewedIn(ctx context.Context, by string, from time.Time, long time.Duration) ([]Notice, error) {
	layout, to := time.DateOnly, from.Add(long-oneDay)
	if long%oneDay != 0 {
		layout, to = time.RFC3339, from.Add(long-time.Second)
	}
	raw, err := b.Web.Get(ctx, fmt.Sprintf("%sadvisories?type=reviewed&per_page=%d&%s=%s..%s", github, most, by, from.Format(layout), to.Format(layout)))
	if len(raw) == 0 {
		return nil, err
	}
	var v []published
	if json.Unmarshal(raw, &v) != nil {
		return nil, errOtherList
	}
	if len(v) >= most && long > time.Hour {
		half := long / 2
		if long > oneDay {
			half = half.Truncate(oneDay)
		}
		a, err1 := b.reviewedIn(ctx, by, from, half)
		c, err2 := b.reviewedIn(ctx, by, from.Add(half), long-half)
		return append(a, c...), errors.Join(err1, err2)
	}
	if len(v) >= most {
		err = errors.Join(err, fmt.Errorf("there were over %d in an hour, so some were left out", most))
	}
	var out []Notice
	for _, p := range v {
		n := p.record("")
		b.Web.seen.Store(n.ID(), n)
		out = append(out, n)
	}
	return out, err
}

// Advisory finds one by its ID. It's errNotFound if nobody lists it.
func (b Builder) Advisory(ctx context.Context, id string) (Notice, error) {
	if !cve.IsAdvisory(id) {
		return Notice{}, fmt.Errorf("%q isn't a GitHub advisory", id)
	}
	var failed error
	for _, p := range b.Projects {
		all, err := b.Project(ctx, p.Repo)
		if i := slices.IndexFunc(all, func(a Notice) bool { return a.ID() == id }); i >= 0 {
			return all[i], nil
		}
		if err == nil && len(all) >= most { // it may be an older one
			var a Notice
			if a, err = b.one(ctx, "repos/"+p.Repo+"/security-advisories/"+id, p.Repo); err == nil {
				return a, nil
			}
		}
		if notThere(err) != nil {
			failed = err
		}
	}
	if n, ok := b.Web.seen.Load(id); ok {
		return n.(Notice), nil
	}
	a, err := b.one(ctx, "advisories/"+id, "")
	if err == nil || failed == nil {
		return a, err
	}
	return a, failed
}

func (b Builder) one(ctx context.Context, path, repo string) (Notice, error) {
	raw, err := b.Web.Get(ctx, github+path)
	if len(raw) == 0 {
		return Notice{}, err
	}
	var p published
	if json.Unmarshal(raw, &p) != nil || p.ID == "" {
		return Notice{}, errOtherList
	}
	return p.record(repo), nil
}

// Standing says whether an advisory still stands by itself. It doesn't once it has a CVE
// number or once nobody lists it. The number is given.
func (b Builder) Standing(ctx context.Context, id string) (number string, gone bool, err error) {
	a, err := b.Advisory(ctx, id)
	if errors.Is(err, errNotFound) {
		return "", true, nil
	}
	return a.CVE, err == nil && a.Withdrawn, err
}

// Linked gives the followed projects' own advisories about a CVE.
func (b Builder) Linked(ctx context.Context, id string) (out []Notice, err error) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range b.Projects {
		wg.Go(func() {
			all, e := b.Project(ctx, p.Repo)
			mu.Lock()
			defer mu.Unlock()
			if notThere(e) != nil {
				err = e
			}
			for _, a := range all {
				if a.CVE == id {
					a.Repo = p.Repo
					out = append(out, a)
				}
			}
		})
	}
	wg.Wait()
	return out, err
}

// buildAdvisory is a case file on one with no CVE number. The lists of exploits and the
// distributions' trackers all go by number, so there's less to find.
func (b Builder) buildAdvisory(ctx context.Context, id string) (CaseFile, error) {
	c := CaseFile{CVE: id, Built: time.Now().UTC()}
	a, err := b.Advisory(ctx, id)
	if errors.Is(err, errNotFound) {
		return c, fmt.Errorf("there's no public advisory %s", id)
	} else if err != nil {
		return c, err
	}
	c.Record = a.Record.Summary()
	c.Gaps = []string{"it has no CVE number, so the lists of exploits and the distributions say nothing about it"}
	c.finish()
	return c, nil
}
