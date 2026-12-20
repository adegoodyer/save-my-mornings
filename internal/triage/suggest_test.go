package triage

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
)

// hosted is a feed that also has projects to look at.
type hosted struct {
	feed
	pages map[string][]investigate.Notice
}

func (h hosted) Project(_ context.Context, repo string) ([]investigate.Notice, error) {
	if repo == "acme/unread" {
		return nil, investigate.ErrLimit
	}
	if all, ok := h.pages[strings.ToLower(repo)]; ok {
		return all, nil
	}
	return nil, errors.New("not found")
}

// finder stands in for Claude with a search. It knows some projects.
type finder struct {
	knows map[string]string
	sent  *[]string
}

func (f finder) Ask(_ context.Context, _, _, input string) (json.RawMessage, error) {
	*f.sent = append(*f.sent, input)
	var names []string
	_ = json.Unmarshal([]byte(input), &names)
	var out []map[string]string
	for _, n := range names {
		out = append(out, map[string]string{"software": n, "project": f.knows[n]})
	}
	out = append(out, map[string]string{"software": "never asked", "project": "a/b"})
	return json.Marshal(map[string]any{"projects": out})
}

func TestSuggest(t *testing.T) {
	const a, b, c = "GHSA-2222-2222-2222", "GHSA-3333-3333-3333", "GHSA-4444-4444-4444"
	h := hosted{pages: map[string][]investigate.Notice{
		"argoproj/argo-cd": {notice(a, "", "argoproj/argo-cd", "", day24), notice(b, "CVE-2031-1", "argoproj/argo-cd", "", 2*day24), notice(c, "", "argoproj/argo-cd", "", 500*day24)},
		"old/library-app":  {notice(a, "", "new/library-app", "", day24)}, // it moved
		"acme/covered":     {notice(a, "CVE-2031-2", "acme/covered", "", day24)},
		"acme/quiet":       {}, "acme/followed": {notice(a, "", "acme/followed", "", day24)}, "acme/refused": {notice(a, "", "acme/refused", "", day24)},
	}}
	image := func(name string, private bool) collect.Package {
		p := collect.Package{Type: "container image", Name: name, Version: "v3.6.6", Private: private}
		if !private {
			p.Ref = "ghcr.io/acme/" + name
		}
		return p
	}
	one := func(p ...collect.Package) Found {
		return Found{Inventory: collect.Inventory{Name: "secret-host", Packages: p}}
	}
	s := systems{"lab": {
		one(image("argocd", true), collect.Package{Type: "golang", Name: "github.com/argoproj/argo-cd/v3", Version: "v3.6.6+dirty"}, collect.Package{Type: "golang", Name: "github.com/some/library", Version: "v3.6.6"}),
		one(image("library", false), collect.Package{Type: "deb", Name: "curl"}), one(image("covered", false)), one(image("quiet", false)), one(image("mystery", false)), one(image("made-up", false)), one(image("unread", false)),
		one(image("followed", false)), one(image("refused", false)), one(image("our-secret-app", true)), one(image("our-secret-app", true)),
	}}
	var sent []string
	e := Engine{Sources: h, Reader: s, Searcher: finder{map[string]string{
		"ghcr.io/acme/library": "old/library-app", "ghcr.io/acme/covered": "https://github.com/acme/covered/", "ghcr.io/acme/quiet": "acme/quiet", "ghcr.io/acme/made-up": "nobody/nothing", "ghcr.io/acme/unread": "acme/unread",
	}, &sent}, Parallel: 2, Say: func(string, ...any) {}}
	known := []config.Source{{GitHub: "acme/followed", For: []string{"ghcr.io/acme/followed"}}, {GitHub: "acme/refused", For: []string{"ghcr.io/acme/refused"}, Off: true}}
	got, err := e.Suggest(t.Context(), pick("lab", "down"), known, noon)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Found) != 2 || got.Found[0].Repo != "argoproj/argo-cd" || !slices.Equal(got.Found[0].Names, []string{"argocd"}) || got.Found[0].Published != 2 || got.Found[0].Unnumbered != 1 || got.Found[1].Repo != "new/library-app" {
		t.Errorf("found: %+v", got.Found)
	}
	if !slices.Equal(got.Covered, []string{"acme/covered"}) || !slices.Equal(got.Quiet, []string{"acme/quiet"}) || !slices.Equal(got.Unknown, []string{"ghcr.io/acme/made-up", "ghcr.io/acme/mystery"}) || got.Private != 1 || len(got.Unseen) != 1 {
		t.Errorf("the rest: %+v", got)
	}
	if !slices.Equal(got.Unread, []string{"acme/unread"}) {
		t.Errorf("not read: %q", got.Unread)
	}
	for _, s := range []string{"our-secret-app", "secret-host", "lab", "curl", "argocd", "followed", "refused"} {
		if strings.Contains(strings.Join(sent, " "), s) {
			t.Errorf("%s was sent: %q", s, sent)
		}
	}
}
