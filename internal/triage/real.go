package triage

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// New makes an engine that works for one profile, with the logins already on this machine.
func New(p config.Profile, say func(string, ...any)) (Engine, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return Engine{}, err
	}
	dir := filepath.Join(cache, "smm")
	c := claude.Code{ConfigDir: p.Get("claude.config_dir"), Model: p.Get("claude.model"), Timeout: p.Lasting("claude.timeout")}
	searching := c
	searching.Search = true
	web := investigate.NewWeb(filepath.Join(dir, "web"), p.Lasting("fresh_for.sources"))
	web.Keep = p.Lasting("keep.downloads")
	web.Waits = []time.Duration{5 * time.Second, 20 * time.Second, time.Minute}
	var projects []match.Project
	for _, s := range p.Sources {
		if !s.Off {
			projects = append(projects, match.Project{Repo: s.GitHub, Names: s.For})
		}
	}
	gate := NewGate(p.Int("claude.parallel"))
	return Engine{
		Sources:  public{investigate.Builder{Web: web, Search: gate.Through(searching), Read: gate.Through(c), Projects: projects}},
		Searcher: gate.Through(searching),
		Projects: projects,
		Reader:   logins{},
		Model:    gate.Through(c),
		Gate:     gate,
		Tidy:     web.Tidy,
		Names:    file(filepath.Join(dir, "profiles", p.Name, "names.json")), // what one profile runs stays out of the others
		Parallel: p.Int("claude.parallel"),
		Say:      say,
	}, nil
}

// Public is the public sources with case files built by b, for an engine put together
// elsewhere, such as on the server.
func Public(b investigate.Builder) Sources { return public{b} }

// NamesFile keeps what packages are called in a file.
func NamesFile(path string) Names { return file(path) }

// For gives the options for a check that a profile's settings ask for.
func For(p config.Profile, now time.Time) Options {
	return Options{CatchUp: p.Lasting("find.catch_up"), DailyLimit: p.Int("claude.daily_limit"), KeepRuns: p.Lasting("keep.runs"), Now: now}
}

type public struct{ investigate.Builder }

func (p public) Changes(ctx context.Context, since, now time.Time, use func(cve.Record)) error {
	return p.Web.Changes(ctx, since, now, use)
}

func (p public) Exploited(ctx context.Context, since time.Time) ([]string, error) {
	return p.Web.Exploited(ctx, since)
}

func (p public) Sources(ctx context.Context) (map[string][]string, error) { return p.Web.Sources(ctx) }

func (p public) Lists(ctx context.Context, r cve.Record) ([]string, []match.Library, error) {
	sources, err := p.Web.Sources(ctx)
	libraries, libErr := p.EveryLibrary(ctx, r)
	return sources[r.CVEMetadata.CVEID], libraries, errors.Join(err, libErr)
}

// logins reads systems with the SSH, Kubernetes and registry logins of whoever runs it.
type logins struct{}

func (logins) Read(ctx context.Context, s config.System) ([]Found, []string, error) {
	one := func(i collect.Inventory, err error) ([]Found, []string, error) {
		i.Name = s.Name
		return []Found{{From: s, Inventory: i}}, i.Gaps, err
	}
	switch {
	case s.Cluster != "":
		c, err := collect.Clusters{}.Read(ctx, s.Cluster)
		if err != nil {
			return nil, nil, err
		}
		c.TellApart()
		var out []Found
		for _, i := range c.Systems {
			i.Name = s.Name + ": " + i.Name
			out = append(out, Found{From: s, Inventory: i})
		}
		return out, c.Gaps, nil
	case s.Machine != "":
		m, err := readMachine(ctx, s.Machine)
		if err != nil {
			return nil, nil, err
		}
		m.Name = s.Name
		return []Found{{From: s, Inventory: m.Inventory, Machine: &m}}, m.Gaps, nil
	case s.Repo != "":
		return one(collect.Syft{}.Repo(ctx, s.Repo))
	default:
		return one(collect.Syft{}.Image(ctx, s.Image))
	}
}

func readMachine(ctx context.Context, host string) (collect.Machine, error) {
	if host == "local" {
		return collect.Machines{}.Local(ctx)
	}
	return collect.Machines{}.Remote(ctx, host)
}

func (logins) Setting(ctx context.Context, s config.System, what collect.Setting) (assess.Fact, error) {
	host := s.Machine
	if host == "local" {
		host = ""
	}
	return collect.Machines{}.Setting(ctx, host, what)
}

// file keeps the book of names on disk.
type file string

func (f file) Load() (match.Book, error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, fs.ErrNotExist) {
		return match.Book{}, nil
	} else if err != nil {
		return nil, err
	}
	book := match.Book{}
	return book, json.Unmarshal(b, &book)
}

func (f file) Save(b match.Book) error {
	if err := os.MkdirAll(filepath.Dir(string(f)), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", " ")
	if err != nil {
		return err
	}
	// in one step, so that stopping halfway doesn't leave half a file
	if err := os.WriteFile(string(f)+".new", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(string(f)+".new", string(f))
}
