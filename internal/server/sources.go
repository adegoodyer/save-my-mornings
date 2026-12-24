package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/alert"
)

// sources are the sites that the hourly check reads besides the CVE list, with what may be missed
// without each. A site that isn't here, such as a page that an advisory links to, never raises a problem.
var sources = map[string]struct{ name, without string }{
	"api.osv.dev":                 {"OSV", "a vulnerable library could be missed, because OSV says which versions of each library a CVE affects"},
	"api.github.com":              {"GitHub's list of advisories", "a vulnerable library or a problem without a CVE number could be missed"},
	"security-tracker.debian.org": {"Debian's security tracker", "a vulnerable package on a Debian system could be missed"},
	"secdb.alpinelinux.org":       {"Alpine's security database", "a vulnerable package on an Alpine system could be missed"},
	"www.cisa.gov":                {"CISA's list of exploited vulnerabilities", "you may not hear that an open vulnerability is now being used in attacks"},
}

const failing = "sources.failing" // the sources that couldn't be read in the latest runs, as JSON

type failure struct {
	Runs  int       `json:"runs"` // in a row
	Since time.Time `json:"since"`
	Error string    `json:"error"`
}

// noteSources counts the runs in a row that couldn't read a source at all. A run that didn't need
// a source, because its copy was still fresh, says nothing either way. The count is stored, so a
// restart doesn't start it again. A run that failed doesn't add to it: that's a problem of its
// own and usually has the same cause.
func (s *Server) noteSources(ctx context.Context, failed bool) error {
	if s.Answers == nil || ctx.Err() != nil {
		return nil
	}
	count, err := s.failing(ctx)
	if err != nil {
		return err
	}
	for host, err := range s.Answers() {
		if _, ok := sources[host]; !ok {
			continue
		}
		if err == nil {
			delete(count, host)
			continue
		}
		if failed {
			continue
		}
		f := count[host]
		f.Runs, f.Error = f.Runs+1, err.Error()
		if f.Since.IsZero() {
			f.Since = s.Now()
		}
		count[host] = f
	}
	b, err := json.Marshal(count)
	if err != nil {
		return err
	}
	return s.Store.SetState(ctx, failing, string(b))
}

func (s *Server) failing(ctx context.Context) (map[string]failure, error) {
	out := map[string]failure{}
	v, err := s.Store.State(ctx, failing)
	if err != nil || v == "" {
		return out, err
	}
	err = json.Unmarshal([]byte(v), &out)
	return out, err
}

// brokenSources gives a problem for each source that FailedRuns in a row couldn't read.
func (s *Server) brokenSources(ctx context.Context) ([]alert.Problem, error) {
	count, err := s.failing(ctx)
	if err != nil {
		return nil, err
	}
	var out []alert.Problem
	for _, host := range slices.Sorted(maps.Keys(count)) {
		f, src := count[host], sources[host]
		if f.Runs < FailedRuns || src.name == "" {
			continue
		}
		out = append(out, alert.Problem{
			Key:   "source:" + host,
			Title: src.name + " can't be read",
			What:  fmt.Sprintf("Until it can, %s. The last %d runs couldn't read it. The latest said: %s", src.without, f.Runs, f.Error),
			Do:    "Check that the server can reach https://" + host + " and that nothing blocks it, such as a network policy or a firewall. If it can, the site is probably down and there's nothing to do: every run tries again.",
			Since: f.Since,
		})
	}
	return out, nil
}
