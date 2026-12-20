package triage

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// Suggestion is a project that publishes advisories about something that runs here.
type Suggestion struct {
	Repo       string   `json:"github"`
	Names      []string `json:"for"`         // what it's called here
	Published  int      `json:"published"`   // in the last year, up to a hundred
	Unnumbered int      `json:"without_cve"` // of those
	Latest     string   `json:"latest"`      // the newest one's title
	LatestOn   string   `json:"latest_on"`
}

// Suggestions are what a look for sources found.
type Suggestions struct {
	Found   []Suggestion `json:"suggestions"`
	Covered []string     `json:"all_have_a_cve"` // projects that there's no need to follow
	Quiet   []string     `json:"no_advisories"`  // projects that have published none
	Unknown []string     `json:"not_found"`      // software whose project wasn't found
	Unread  []string     `json:"not_read"`       // projects that GitHub's limit kept from being read
	Private int          `json:"private"`        // images whose names weren't sent anywhere
	Unseen  []Unseen     `json:"unseen"`
	Gaps    []string     `json:"gaps"`
}

// projects is what reads them.
type projects interface {
	Project(ctx context.Context, repo string) ([]investigate.Notice, error)
}

//go:embed suggest.md
var suggestPrompt string

const suggestSchema = `{"type":"object","additionalProperties":false,"required":["projects"],"properties":{"projects":{"type":"array","items":{
"type":"object","additionalProperties":false,"required":["software","project"],"properties":{"software":{"enum":["SOFTWARE"]},
"project":{"type":"string","description":"owner/name on GitHub or empty"}}}}}}`

// Suggest looks for projects that publish advisories about what runs here. known are those that
// were decided on before. Only the names of public images and programs are sent.
func (e Engine) Suggest(ctx context.Context, systems []config.System, known []config.Source, now time.Time) (Suggestions, error) {
	var out Suggestions
	reader, ok := e.Sources.(projects)
	if !ok {
		return out, errors.New("these sources can't be searched")
	}
	e.Say("reading %s", count(len(systems), "system"))
	var r Report
	found := e.read(ctx, systems, &r)
	out.Unseen = r.Unseen

	names, ask, private := software(found, known)
	out.Private = private
	if len(ask) > 0 {
		e.Say("looking for the projects behind %s", count(len(ask), "piece")+" of software")
		answers, err := e.findProjects(ctx, ask)
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			out.Gaps = append(out.Gaps, "not all projects could be looked for: "+err.Error())
		}
		for _, n := range ask {
			switch repo := answers[n]; {
			case repo != "":
				names[repo] = append(names[repo], n)
			case err == nil:
				out.Unknown = append(out.Unknown, n)
			}
		}
	}

	e.Say("reading what %s published", count(len(names), "project"))
	var mu sync.Mutex
	by := map[string]*Suggestion{}
	var repos []string
	for repo := range names {
		repos = append(repos, repo)
	}
	slices.Sort(repos)
	each(repos, 8, func(repo string) {
		all, err := reader.Project(ctx, repo)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case errors.Is(err, investigate.ErrLimit):
			out.Unread = append(out.Unread, repo)
			return
		case err != nil && len(all) == 0: // there's no such project, so whoever named it was wrong
			out.Unknown = append(out.Unknown, names[repo]...)
			return
		case len(all) == 0:
			out.Quiet = append(out.Quiet, repo)
			return
		}
		moved := all[0].Repo // its name as it is now
		s := by[strings.ToLower(moved)]
		if s == nil {
			s = &Suggestion{Repo: moved, Latest: all[0].Record.Containers.CNA.Title, LatestOn: day(all[0].Record.CVEMetadata.DatePublished)}
			by[strings.ToLower(moved)] = s
			for _, n := range all {
				if n.Record.Published().After(now.AddDate(-1, 0, 0)) {
					s.Published++
					if n.CVE == "" {
						s.Unnumbered++
					}
				}
			}
		}
		s.Names = append(s.Names, names[repo]...)
	})
	for _, s := range by {
		slices.Sort(s.Names)
		s.Names = slices.Compact(s.Names)
		switch {
		case slices.ContainsFunc(known, func(k config.Source) bool { return strings.EqualFold(k.GitHub, s.Repo) }):
		case s.Unnumbered == 0:
			out.Covered = append(out.Covered, s.Repo)
		default:
			out.Found = append(out.Found, *s)
		}
	}
	// those that only it would find come first
	slices.SortFunc(out.Found, func(a, b Suggestion) int {
		return cmp.Or(b.Unnumbered-a.Unnumbered, b.Published-a.Published, strings.Compare(a.Repo, b.Repo))
	})
	slices.Sort(out.Covered)
	slices.Sort(out.Quiet)
	slices.Sort(out.Unknown)
	slices.Sort(out.Unread)
	return out, ctx.Err()
}

// software sorts what runs into projects that the package lists name and software whose
// project has to be found.
func software(found []Found, known []config.Source) (byRepo map[string][]string, ask []string, private int) {
	decided := map[string]bool{}
	for _, s := range known {
		decided["repo "+strings.ToLower(s.GitHub)] = true
		for _, n := range s.For {
			decided[strings.ToLower(n)] = true
		}
	}
	byRepo = map[string][]string{}
	hidden, seen := map[string]bool{}, map[string]bool{}
	for _, f := range found {
		image := match.Image(f.Inventory)
		var repos []string
		for _, p := range f.Packages {
			if r := match.MainRepo(p, image); r != "" && !decided["repo "+strings.ToLower(r)] {
				if !slices.ContainsFunc(repos, func(o string) bool { return strings.EqualFold(o, r) }) {
					repos = append(repos, r)
				}
				if byRepo[r] == nil {
					byRepo[r] = []string{}
				}
			}
		}
		for _, p := range f.Packages {
			own := match.Own(p)
			if len(own) == 0 || slices.Contains([]string{"deb", "rpm", "apk"}, p.Type) || slices.ContainsFunc(own, func(n string) bool { return decided[n] }) {
				continue // a distribution's packages have its tracker
			}
			name := own[0]
			// argocd's program is argoproj/argo-cd's. postgres has a small tool of somebody else's
			// in it, so that doesn't say whose it is
			if i := slices.IndexFunc(repos, func(r string) bool { return match.Alike(p.Name, r) }); i >= 0 {
				if !slices.Contains(byRepo[repos[i]], name) {
					byRepo[repos[i]] = append(byRepo[repos[i]], name)
				}
				continue
			}
			switch {
			case seen[name]:
			case p.Private:
				if !hidden[name] {
					hidden[name] = true
					private++
				}
			default:
				seen[name] = true
				ask = append(ask, name)
			}
		}
	}
	slices.Sort(ask)
	return byRepo, ask, private
}

// findProjects asks for the projects behind software, a batch at a time.
func (e Engine) findProjects(ctx context.Context, names []string) (map[string]string, error) {
	out := map[string]string{}
	var mu sync.Mutex
	var first error
	each(slices.Collect(slices.Chunk(names, 15)), max(1, e.Parallel), func(part []string) {
		list, _ := json.Marshal(part)
		raw, err := e.Searcher.Ask(ctx, suggestPrompt, strings.Replace(suggestSchema, `["SOFTWARE"]`, string(list), 1), string(list))
		var a struct {
			Projects []struct{ Software, Project string }
		}
		if err == nil {
			err = json.Unmarshal(raw, &a)
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			first = cmp.Or(first, err)
			return
		}
		for _, p := range a.Projects {
			repo := strings.Trim(strings.TrimPrefix(strings.TrimSpace(p.Project), "https://github.com/"), "/")
			if slices.Contains(part, p.Software) && strings.Count(repo, "/") == 1 {
				out[p.Software] = repo
			}
		}
	})
	return out, first
}
