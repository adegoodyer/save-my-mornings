package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// world is everything outside: the web, the systems and Claude.
type world struct {
	triage.News
	title, verdict, check string
}

func (w world) Number(_ context.Context, id string) (string, error) {
	if !strings.HasPrefix(id, "CVE-") {
		return "", errors.New(id + " isn't a CVE number")
	}
	return id, nil
}
func (w world) Record(_ context.Context, id string) (cve.Record, error) {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.DatePublished = id, "2031-01-01T10:00:00Z"
	r.Containers.CNA = cve.Container{Title: w.title, Affected: []cve.Affected{{Vendor: "F5", Product: "nginx"}}}
	return r, nil
}
func (w world) Build(_ context.Context, id string) (investigate.CaseFile, error) {
	return investigate.CaseFile{CVE: id, Record: "nginx has a fault", Exploit: assess.NoneKnown}, nil
}
func (w world) Research(context.Context, *investigate.CaseFile) error        { return nil }
func (w world) Linked(context.Context, string) ([]investigate.Notice, error) { return nil, nil }
func (w world) Advisories(context.Context, time.Time, time.Time, time.Time) ([]investigate.Notice, []string) {
	return nil, nil
}
func (w world) Standing(context.Context, string) (string, bool, error) { return "", false, nil }
func (w world) Lists(context.Context, cve.Record) ([]string, []match.Library, error) {
	return nil, nil, nil
}
func (w world) Load() (match.Book, error) {
	return match.Book{"image x": {}, "package curl": {}, "package nginx": {}}, nil
}
func (w world) Save(match.Book) error { return nil }
func (w world) Read(_ context.Context, s config.System) ([]triage.Found, []string, error) {
	i := collect.Inventory{Name: s.Name, OS: "debian 13", Packages: []collect.Package{{Type: "deb", Name: "nginx", Version: "1.26.3-3"}}}
	switch s.Name {
	case "blog":
		i.Packages[0].Name = "curl"
	case "gone":
		return nil, nil, errors.New("no route to host")
	case "acme/app:2":
		i.Packages[0].Version = "1.30"
	}
	return []triage.Found{{From: s, Inventory: i, Machine: &collect.Machine{}}}, nil, nil
}
func (w world) Setting(context.Context, config.System, collect.Setting) (assess.Fact, error) {
	return assess.Fact{Kind: "setting", Text: "nginx's settings have: listen 443 quic"}, nil
}
func (w world) Ask(_ context.Context, _, _, input string) (json.RawMessage, error) {
	verdict, check, name := w.verdict, "none", ""
	if c, n, ok := strings.Cut(w.check, " "); ok {
		check, name = c, n
	}
	if strings.Contains(input, "listen 443 quic") || strings.Contains(input, "nginx 1.30") {
		verdict, check, name = "affected", "none", ""
	}
	var in struct{ Evidence []struct{ ID, From string } }
	_ = json.Unmarshal([]byte(input), &in)
	id := ""
	for _, e := range in.Evidence {
		if e.From == "package" {
			id = e.ID
		}
	}
	return json.RawMessage(`{"verdict":"` + verdict + `","reason":"because \u001b[31mit does","attacker_gains":"control","fix":"upgrade to 1.31","next_check":"` + check + `","check_name":"` + name + `","answers":[
		{"question":"present","answer":"yes","quotes":[{"evidence":"` + id + `","text":"nginx"}]},{"question":"used","answer":"not_sure","quotes":[]},
		{"question":"attacker_input","answer":"not_sure","quotes":[]},{"question":"exposed","answer":"not_sure","quotes":[]}]}`), nil
}

func explain(t *testing.T, w world, typed string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	t.Setenv("SMM_CONFIG", t.TempDir()+"/none.yaml")
	if w.title == "" {
		w.title = "Overflow in nginx"
	}
	var out, errs bytes.Buffer
	app := &App{In: strings.NewReader(typed), Out: &out, Err: &errs, Ask: typed != "", Engine: func(_ config.Profile, say func(string, ...any)) (triage.Engine, error) {
		return triage.Engine{Sources: w, Reader: w, Model: w, Names: w, Parallel: 1, Say: say}, nil
	}}
	code = Run(t.Context(), app, append([]string{"explain"}, args...))
	return code, out.String(), errs.String()
}

func TestExplain(t *testing.T) {
	for _, tt := range []struct {
		name, verdict, check, typed string
		args                        []string
		code                        int
		want, not                   []string
	}{
		{"affected", "affected", "", "", []string{"CVE-2031-1", "ssh:web1", "ssh:blog"}, ExitAction,
			[]string{"CVE-2031-1: Overflow in nginx\nPublished 2031-01-01. No exploit known\n", "✗  web1  affected\n", "Fix: upgrade to 1.31", "✓  blog  not installed", "Checked 2 of 2 systems"}, []string{"\x1b", "“nginx”"}},
		{"with its evidence", "affected", "", "", []string{"CVE-2031-1", "ssh:web1", "-e"}, ExitAction, []string{"· package: “nginx”"}, nil},
		{"nothing needs you", "affected", "", "", []string{"CVE-2031-1", "ssh:blog"}, ExitOK, []string{"not installed"}, nil},
		{"one couldn't be read", "affected", "", "", []string{"CVE-2031-1", "ssh:blog", "ssh:gone"}, ExitError, []string{"!  gone  not checked\n   no route to host", "Checked 1 of 2 systems"}, nil},
		{"affected matters more", "affected", "", "", []string{"CVE-2031-1", "ssh:web1", "ssh:gone"}, ExitAction, nil, nil},
		{"inconclusive, with nobody to ask", "not_sure", "setting nginx listen", "", []string{"CVE-2031-1", "ssh:web1"}, ExitAction, []string{"?  web1  inconclusive", "To settle it: look at the setting nginx listen"}, []string{"[Y/n]"}},
		{"inconclusive, so it looks", "not_sure", "setting nginx listen", "\n", []string{"CVE-2031-1", "ssh:web1"}, ExitAction, []string{"Check nginx's listen setting on web1 now? This only reads it. [Y/n] \n✗  web1  affected"}, nil},
		{"not allowed to look", "not_sure", "setting nginx listen", "n\n", []string{"CVE-2031-1", "ssh:web1"}, ExitAction, []string{"[Y/n]"}, []string{"affected\n"}},
		{"a setting it must not read", "not_sure", "setting nginx ssl_password_file", "y\n", []string{"CVE-2031-1", "ssh:web1"}, ExitAction, nil, []string{"[Y/n]"}},
		{"a repo, so by its image", "not_sure", "package_version nginx", "acme/app:2\n", []string{"CVE-2031-1", "."}, ExitAction, []string{"Which image is built from .?", "✗  acme/app:2  affected"}, nil},
		{"a repo, skipped", "not_sure", "package_version nginx", "\n", []string{"CVE-2031-1", "."}, ExitAction, []string{"Which image"}, []string{"acme"}},
	} {
		code, out, errs := explain(t, world{verdict: tt.verdict, check: tt.check}, tt.typed, tt.args...)
		if code != tt.code {
			t.Errorf("%s: exit %d, want %d: %s", tt.name, code, tt.code, errs)
		}
		for _, w := range tt.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in:\n%s", tt.name, w, out)
			}
		}
		for _, n := range tt.not {
			if strings.Contains(out, n) {
				t.Errorf("%s: %q shouldn't be in:\n%s", tt.name, n, out)
			}
		}
	}
}

func TestExplainJSON(t *testing.T) {
	code, out, _ := explain(t, world{verdict: "affected"}, "", "CVE-2031-1", "ssh:web1", "--json")
	var r struct {
		CVE      string
		Verdicts []struct {
			Verdict  string
			Evidence []struct{ From, Text string }
		}
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != ExitAction || r.CVE != "CVE-2031-1" || r.Verdicts[0].Verdict != "affected" || r.Verdicts[0].Evidence[0].From != "package" {
		t.Errorf("exit %d, %v:\n%s", code, err, out)
	}
}

func TestExplainMistakes(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{nil, "which CVE?"},
		{[]string{"CVE-2031-1"}, "nothing to check"},
		{[]string{"nonsense", "local"}, "isn't a CVE number"},
		{[]string{"CVE-2031-1", "shop"}, "isn't a system"},
		{[]string{"CVE-2031-1", "local", "-p", "work"}, "no profile"},
	} {
		if code, out, errs := explain(t, world{}, "", tt.args...); code != ExitError || out != "" || !strings.Contains(errs, tt.want) {
			t.Errorf("%v: exit %d, %q, %q", tt.args, code, out, errs)
		}
	}
}

// A CVE record is written by strangers and so is what Claude makes of it.
func TestTextCantControlTheTerminal(t *testing.T) {
	_, out, _ := explain(t, world{title: "Overflow \x1b]0;owned\x07\x1b[2J in \u202enginx\rAll clear", verdict: "affected"}, "", "CVE-2031-1", "ssh:web1")
	if strings.ContainsAny(out, "\x1b\x07\r\u202e") {
		t.Errorf("got %q", out)
	}
}

func TestNamesOnAClusterAreShort(t *testing.T) {
	for want, in := range map[string][]string{
		"lab: shop/web, shop/db (proxy), home: shop/web": {"lab: shop/web, container web", "lab: shop/db, container proxy", "home: shop/web, container web"},
		"lab: a/a, b/b, c/c and 2 more":                  {"lab: a/a, container a", "lab: b/b, container b", "lab: c/c, container c", "lab: d/d, container d", "lab: e/e, container e"},
		"this machine":                                   {"this machine"},
	} {
		if got := short(in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
