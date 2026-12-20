package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// library has three projects, two of which are worth following.
type library struct{ world }

func (library) Project(_ context.Context, repo string) ([]investigate.Notice, error) {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.DatePublished = "GHSA-2222-2222-2222", noon.Add(-24*time.Hour).Format(time.RFC3339)
	r.Containers.CNA.Title = "Takeover of " + repo
	n := investigate.Notice{Repo: repo, Record: r}
	if repo == "acme/covered" {
		n.CVE = "CVE-2031-1"
	}
	return []investigate.Notice{n}, nil
}

func (library) Read(context.Context, config.System) ([]triage.Found, []string, error) {
	var out []triage.Found
	for _, n := range []string{"one", "two", "covered"} {
		out = append(out, triage.Found{Inventory: collect.Inventory{Packages: []collect.Package{{Type: "golang", Name: "github.com/acme/" + n}, {Type: "container image", Name: n, Private: true}}}})
	}
	return out, nil, nil
}

func TestSources(t *testing.T) {
	run := func(in string, args ...string) (int, string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		app := &App{In: strings.NewReader(in), Out: &out, Err: &errs, Ask: in != "", Now: func() time.Time { return noon }, Engine: func(config.Profile, func(string, ...any)) (triage.Engine, error) {
			return triage.Engine{Sources: library{}, Reader: library{}, Say: func(string, ...any) {}}, nil
		}}
		code := Run(t.Context(), app, append([]string{"sources"}, args...))
		return code, out.String(), errs.String()
	}
	file := func() string {
		b, err := os.ReadFile(os.Getenv("SMM_CONFIG"))
		must(t, err)
		return string(b)
	}
	has := func(text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("no %q in:\n%s", w, text)
			}
		}
	}
	kept(t, nil)
	_, out, _ := run("")
	has(out, "CVE list", "None. To see which are worth it: smm sources suggest")

	// with nobody to ask it only shows them
	before := file()
	code, out, _ := run("", "suggest")
	has(out, "2 projects publish", "1 in the last year, 1 with no CVE number", "Newest: Takeover of acme/one, 2031-01-09", "To follow it: smm sources add acme/one one", "1 more gave every one of the last year a CVE number")
	if code != ExitOK || file() != before {
		t.Errorf("exit %d, the file is:\n%s", code, file())
	}
	// nor when it's stopped halfway
	if code, _, errs := run("y\n", "suggest"); code != ExitError || file() != before || !strings.Contains(errs, "nothing written") {
		t.Errorf("stopped: exit %d, %s", code, errs)
	}
	_, out, _ = run("n\n\n", "suggest")
	has(out, "If you follow a project, smm check reads its page too", "Nothing is saved until you've answered", "Follow it? [Y/n/never]", "Following 1 more")
	if s := file(); strings.Contains(s, "acme/one") || !strings.Contains(s, "acme/two") {
		t.Errorf("said no to one and yes to two:\n%s", s)
	}
	_, out, _ = run("never\n", "suggest")
	if strings.Contains(out, "acme/two") || !strings.Contains(file(), "off: true") {
		t.Errorf("it asks again about two or forgot one:\n%s\n%s", out, file())
	}
	_, out, _ = run("", "suggest")
	has(out, "No new projects to follow")

	if code, _, errs := run("", "add", "acme/three", "api", "web"); code != ExitOK {
		t.Errorf("add: %s", errs)
	}
	_, out, _ = run("")
	has(out, "acme/one  off", "acme/two  two", "acme/three  api, web")
	if code, _, errs := run("", "remove", "acme/three"); code != ExitOK || strings.Contains(file(), "three") {
		t.Errorf("remove: %s", errs)
	}
	_, out, _ = run("", "--json")
	var v struct{ Followed []config.Source }
	if err := json.Unmarshal([]byte(out), &v); err != nil || len(v.Followed) != 2 {
		t.Errorf("JSON: %v\n%s", err, out)
	}
	if code, _, errs := run("", "add", "nonsense"); code != ExitError || !strings.Contains(errs, "such as argoproj/argo-cd") {
		t.Errorf("exit %d, %s", code, errs)
	}
}

func TestChoice(t *testing.T) {
	for typed, want := range map[string]string{"\n": "y", "Y\n": "y", "yes\n": "y", "n\n": "n", "No\n": "n", "never": "never", "smm check\nnever\n": "never", "": "", "what\n": ""} {
		var out bytes.Buffer
		got, ok := choice(t.Context(), &out, bufio.NewReader(strings.NewReader(typed)), "? ")
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q, %t", typed, got, ok)
		}
		if asked := strings.Count(out.String(), "Please answer"); asked != 0 && strings.Count(typed, "\n") < 1 {
			t.Errorf("%q: asked again %d times", typed, asked)
		}
	}
	// Ctrl+C ends it at once, though nobody has typed anything
	nobody, _ := io.Pipe()
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, ok := choice(ctx, io.Discard, bufio.NewReader(nobody), "? "); ok {
		t.Error("it went on")
	}
}

func TestWhatGitHubsLimitLeftOut(t *testing.T) {
	kept(t, nil)
	show := func() string {
		var out bytes.Buffer
		app := &App{In: strings.NewReader(""), Out: &out}
		s := triage.Suggestions{Found: []triage.Suggestion{{Repo: "acme/one", Unnumbered: 1}}, Unread: []string{"acme/two", "acme/three"}}
		must(t, app.choose(t.Context(), s, os.Getenv("SMM_CONFIG"), config.Profile{Name: "home"}))
		return out.String()
	}
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	out := show()
	limit := strings.Index(out, "before 2 projects could be read: acme/two, acme/three")
	if limit < 0 || limit > strings.Index(out, "acme/one") || !strings.Contains(out, "GITHUB_TOKEN=$(gh auth token) smm sources suggest") {
		t.Errorf("it has to come before the first project:\n%s", out)
	}
	t.Setenv("GH_TOKEN", "x")
	if out := show(); strings.Contains(out, "gh auth token") || !strings.Contains(out, "in an hour") {
		t.Errorf("with a login:\n%s", out)
	}
}
