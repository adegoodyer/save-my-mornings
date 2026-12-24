package investigate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/match"
)

const projectPage = "https://api.github.com/repos/acme/shop/security-advisories?state=published&sort=published&direction=desc&per_page=100"

// The text is what people type, so it comes in every form.
func TestRanges(t *testing.T) {
	for _, tt := range []struct{ said, patched, want string }{
		{"< 2.0.0", "2.0.0", "0<2.0.0"},
		{">= 3.0.0, < 3.4.19 || >= 3.5.0, < 3.5.13", "3.4.19, 3.5.13", "3.0.0<3.4.19 3.5.0<3.5.13"},
		{">= 3.0.0, < 3.4.19, >= 3.5.0, < 3.5.13", "", "3.0.0<3.4.19 3.5.0<3.5.13"},
		{">=v1.0,<v1.2", "", "1.0<1.2"},
		{"<= 0.62.0", "0.63.0", "0<0.63.0"},
		{"<= 0.62.0", "", "0<=0.62.0"},
		{"<= 2026.2.2, <= 2025.12.4", "2026.2.3, 2025.12.5", "0<=2026.2.2 0<=2025.12.4"},
		{"1.2.3", "", "1.2.3"},
		{">= 2.0.0", "", "2.0.0"},
		{"all versions before the rewrite", "", "all versions before the rewrite"},
		{"all before 2.0", "2.0.1", "all before 2.0<2.0.1"},
		{"", "", ""},
	} {
		var got []string
		for _, v := range versions(tt.said, tt.patched) {
			s := v.Version
			if v.LessThan != "" {
				s += "<" + v.LessThan
			} else if v.LessThanOrEqual != "" {
				s += "<=" + v.LessThanOrEqual
			}
			if v.Status != "affected" {
				t.Errorf("%q: status %q", tt.said, v.Status)
			}
			got = append(got, s)
		}
		if strings.Join(got, " ") != tt.want {
			t.Errorf("%q fixed in %q: got %q, want %q", tt.said, tt.patched, got, tt.want)
		}
	}
}

func onGitHub(id, number, more string) string {
	if number == "" {
		number = "null"
	} else {
		number = `"` + number + `"`
	}
	return fmt.Sprintf(`{"ghsa_id":%q,"cve_id":%s,"html_url":"https://github.com/acme/shop/security/advisories/%s","summary":"Takeover of shop","description":"Anyone can log in.",
		"severity":"high","published_at":"2031-01-02T10:00:00Z","state":"published","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/acme/shop"},"vulnerable_version_range":"< 1.2.0","patched_versions":"1.2.0"}]%s}`, id, number, id, more)
}

func TestProjectsAdvisories(t *testing.T) {
	ctx := context.Background()
	b, _ := builder(t, map[string]string{
		projectPage: "[" + strings.Join([]string{onGitHub("GHSA-2222-2222-2222", "", ""), onGitHub("GHSA-3333-3333-3333", "CVE-2031-1000", ""), onGitHub("GHSA-4444-4444-4444", "", `,"withdrawn_at":"2031-01-03T00:00:00Z"`)}, ",") + "]",
		"https://api.github.com/advisories?type=reviewed&per_page=100&published=2031-01-01..2031-01-03": `[{"ghsa_id":"GHSA-5555-5555-5555","html_url":"https://github.com/advisories/GHSA-5555-5555-5555","summary":"Crash in lib",
			"published_at":"2031-01-01T10:00:00Z","vulnerabilities":[{"package":{"ecosystem":"pip","name":"lib"},"vulnerable_version_range":"< 2","first_patched_version":"2.0.1"}]}]`,
		"https://api.github.com/advisories?type=reviewed&per_page=100&updated=2031-01-01..2031-01-03": "[]",
	})
	b.Projects = []match.Project{{Repo: "acme/shop"}, {Repo: "acme/gone"}}
	day := time.Date(2031, 1, 1, 9, 0, 0, 0, time.UTC)
	got, gaps := b.Advisories(ctx, day, day, day.Add(24*time.Hour))
	var ids []string
	for _, n := range got {
		ids = append(ids, n.ID()+n.CVE)
	}
	if !slices.Equal(ids, []string{"GHSA-2222-2222-2222", "GHSA-3333-3333-3333CVE-2031-1000", "GHSA-4444-4444-4444", "GHSA-5555-5555-5555"}) || !got[2].Withdrawn || got[0].Repo != "acme/shop" || got[3].Repo != "" {
		t.Errorf("got %+v", got)
	}
	// a project that's gone is said, as silence would be taken for good news
	if len(gaps) != 1 || !strings.Contains(gaps[0], "acme/gone") || !strings.Contains(gaps[0], "no such project") {
		t.Errorf("gaps: %q", gaps)
	}
	if a := got[3].Record.Containers.CNA.Affected[0]; a.CollectionURL != "PyPI" || a.Versions[0].LessThan != "2" {
		t.Errorf("a library: %+v", a)
	}

	c, err := b.Build(ctx, "GHSA-2222-2222-2222")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GHSA-2222-2222-2222", "Takeover of shop", "Anyone can log in.", "0 up to, not including 1.2.0 affected", "in the project's own words: github.com/acme/shop < 1.2.0. Fixed in 1.2.0", "Rated high"} {
		if !strings.Contains(c.Record, want) {
			t.Errorf("no %q in:\n%s", want, c.Record)
		}
	}
	if len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], "no CVE number") {
		t.Errorf("that nobody lists its exploits isn't said: %q", c.Gaps)
	}

	for id, want := range map[string]string{"GHSA-2222-2222-2222": " false", "GHSA-3333-3333-3333": "CVE-2031-1000 false", "GHSA-4444-4444-4444": " true", "GHSA-9999-9999-9999": " true"} {
		number, gone, err := b.Standing(ctx, id)
		if s := fmt.Sprint(number, " ", gone); err != nil || strings.TrimSpace(s) != strings.TrimSpace(want) {
			t.Errorf("%s: got %q, %v", id, s, err)
		}
	}
	if l, err := b.Linked(ctx, "CVE-2031-1000"); err != nil || len(l) != 1 || l[0].Repo != "acme/shop" {
		t.Errorf("linked: %+v, %v", l, err)
	}
}

// Not being able to ask isn't the same as it being gone, which would close a verdict.
func TestStandingWhenGitHubIsDown(t *testing.T) {
	b, _ := builder(t, map[string]string{projectPage: "down"})
	b.Projects = []match.Project{{Repo: "acme/shop"}}
	if _, gone, err := b.Standing(context.Background(), "GHSA-2222-2222-2222"); err == nil || gone {
		t.Errorf("gone %t, %v", gone, err)
	}
}

func TestABusyStretchIsReadInParts(t *testing.T) {
	var all []string
	for i := range most {
		all = append(all, fmt.Sprintf(`{"ghsa_id":"GHSA-2222-2222-%d"}`, 1000+i))
	}
	full := "[" + strings.Join(all, ",") + "]"
	const list = "https://api.github.com/advisories?type=reviewed&per_page=100&published="
	pages := map[string]string{
		list + "2031-01-01..2031-01-03": full, list + "2031-01-01..2031-01-01": full, list + "2031-01-02..2031-01-03": `[{"ghsa_id":"GHSA-5555-5555-5555"}]`,
		list + "2031-01-01T00:00:00Z..2031-01-01T11:59:59Z": `[{"ghsa_id":"GHSA-6666-6666-6666"}]`, list + "2031-01-01T12:00:00Z..2031-01-01T23:59:59Z": `[{"ghsa_id":"GHSA-7777-7777-7777"}]`,
	}
	b, _ := builder(t, pages)
	start := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	if got, err := b.reviewedIn(context.Background(), "published", start, 3*oneDay); len(got) != 3 || err != nil {
		t.Errorf("a busy day: got %d, %v", len(got), err)
	}
	pages = map[string]string{list + "2031-01-01T00:00:00Z..2031-01-01T00:59:59Z": full}
	b, _ = builder(t, pages)
	if got, err := b.reviewedIn(context.Background(), "published", start, time.Hour); len(got) != most || err == nil || !strings.Contains(err.Error(), "left out") {
		t.Errorf("a busy hour: got %d, %v", len(got), err)
	}
}

// GitHub gives some the date on which the project published them, weeks before it reviewed them. A
// search by that date doesn't find them any more.
func TestReviewedLongAfterItWasPublished(t *testing.T) {
	const list = "https://api.github.com/advisories?type=reviewed&per_page=100&"
	one := func(id, published, reviewed string) string {
		return fmt.Sprintf(`{"ghsa_id":%q,"cve_id":"CVE-2030-1","published_at":%q,"github_reviewed_at":%q,"updated_at":"2031-02-03T00:00:00Z","vulnerabilities":[{"package":{"ecosystem":"npm","name":"lib"}}]}`, id, published, reviewed)
	}
	both := one("GHSA-3333-3333-3333", "2031-02-02T10:00:00Z", "2031-02-02T10:00:00Z")
	b, _ := builder(t, map[string]string{
		list + "published=2031-02-01..2031-02-03": "[" + both + "]",
		list + "updated=2031-02-01..2031-02-03": "[" + strings.Join([]string{both, one("GHSA-2222-2222-2222", "2030-11-20T10:00:00Z", "2031-02-02T10:00:00Z"),
			one("GHSA-4444-4444-4444", "2030-11-20T10:00:00Z", "2030-11-21T10:00:00Z")}, ",") + "]",
	})
	since := time.Date(2031, 2, 1, 0, 0, 0, 0, time.UTC)
	got, gaps := b.Advisories(context.Background(), since, since, since.Add(2*oneDay))
	if len(gaps) > 0 || len(got) != 2 || got[0].ID() != "GHSA-2222-2222-2222" || got[1].ID() != "GHSA-3333-3333-3333" {
		t.Fatalf("one that was only edited or comes twice shouldn't be there: %+v, %q", got, gaps)
	}
	if want := time.Date(2031, 2, 2, 10, 0, 0, 0, time.UTC); !got[0].Listed.Equal(want) {
		t.Errorf("listed %s, want %s", got[0].Listed, want)
	}
}

type limited struct{ tokens []string }

func (l *limited) RoundTrip(r *http.Request) (*http.Response, error) {
	l.tokens = append(l.tokens, r.URL.Hostname()+" "+r.Header.Get("Authorization"))
	return &http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Header: http.Header{"X-Ratelimit-Remaining": {"0"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// The token is GitHub's and nobody else gets it.
func TestTheTokenOnlyGoesToGitHub(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "t0ken")
	l := &limited{}
	w := NewWeb(t.TempDir(), 0)
	w.client.Transport = l
	b := Builder{Web: w}
	if _, err := b.Project(context.Background(), "acme/shop"); !errors.Is(err, ErrLimit) {
		t.Errorf("got %v", err)
	}
	for _, other := range []string{"https://api.github.com.example.com/x", "https://github.com/x", "https://raw.githubusercontent.com/x"} {
		_, _ = w.Get(context.Background(), other)
	}
	if want := []string{"api.github.com Bearer t0ken", "api.github.com.example.com ", "github.com ", "raw.githubusercontent.com "}; !slices.Equal(l.tokens, want) {
		t.Errorf("got %q", l.tokens)
	}
	for _, bad := range []string{"", "shop", "acme/shop/..", "acme/../x", "../x", "acme/shop?x=1"} {
		if _, err := b.Project(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "isn't a project") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
