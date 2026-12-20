package doctor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/config"
)

var noon = time.Date(2031, 1, 10, 12, 0, 0, 0, time.UTC)

// well is a machine where everything works. A test changes what one command says.
func well(says map[string]error, prints map[string]string) Outside {
	return Outside{
		Now:   func() time.Time { return noon },
		Reach: func(_ context.Context, address string) error { return says[address] },
		Run: func(_ context.Context, env []string, name string, args ...string) (string, error) {
			line := name + " " + strings.Join(args, " ")
			// the longest that fits, so that the order of a map doesn't matter
			best := ""
			for k := range says {
				if strings.HasPrefix(line, k) && len(k) > len(best) {
					best = k
				}
			}
			for k := range prints {
				if strings.HasPrefix(line, k) && len(k) > len(best) {
					best = k
				}
			}
			if best != "" {
				return prints[best], says[best]
			}
			switch {
			case line == "claude --version":
				return "2.1.0 (Claude Code)\n", nil
			case strings.HasPrefix(line, "claude auth"):
				return `{"loggedIn": true, "email": "someone@example.com"}`, nil
			case strings.Contains(line, "sbomreports"):
				return `{"items":[{}]}`, nil
			}
			return "", nil
		},
	}
}

func patient(t *testing.T, systems string) Patient {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("profiles: {home: {systems: ["+systems+"]}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := config.Load(file, "")
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	return Patient{File: file, Profile: p, Checked: noon.Add(-time.Hour), Dir: state}
}

const everything = `{name: lab, cluster: admin@lab}, {name: web, machine: web1}, {name: here, machine: local}, {name: shop, image: "acme/shop:1"}`

func TestAllIsWell(t *testing.T) {
	for _, f := range Examine(t.Context(), patient(t, everything), well(nil, nil)) {
		if f.State != Fine || f.Fix != "" {
			t.Errorf("%+v", f)
		}
	}
}

// UAT 1.17: each of these is found, with how to fix it.
func TestFindsWhatsWrong(t *testing.T) {
	gone := &exec.Error{Name: "x", Err: exec.ErrNotFound}
	for _, tt := range []struct {
		name       string
		says       map[string]error
		prints     map[string]string
		change     func(*Patient)
		state      State
		area, text string
		fix        string
	}{
		{name: "no Claude", says: map[string]error{"claude": gone}, state: Broken, area: "claude", text: "isn't installed", fix: "setup"},
		{name: "no Claude login", says: map[string]error{"claude auth": errors.New("exit status 1")}, prints: map[string]string{"claude auth": `{"loggedIn": false}`}, state: Broken, area: "claude", text: "isn't logged in", fix: "/login"},
		{name: "an old Claude", says: map[string]error{"claude auth": errors.New("unknown command")}, state: Warning, area: "claude", text: "isn't known: unknown command", fix: "claude update"},
		{name: "no Syft", says: map[string]error{"syft": gone}, state: Broken, area: "syft", text: "isn't installed", fix: "anchore/syft"},
		{name: "a server that's down", says: map[string]error{"ssh": errors.New("Connection timed out: exit status 255")}, state: Broken, area: "web", text: "timed out", fix: "ssh web1"},
		{name: "a server that says no", says: map[string]error{"ssh": errors.New("Permission denied (publickey).: exit status 255")}, state: Broken, area: "web", text: "refused", fix: "ssh-copy-id web1"},
		{name: "a new server", says: map[string]error{"ssh": errors.New("Host key verification failed.: exit status 255")}, state: Broken, area: "web", text: "isn't known", fix: "Check the key"},
		{name: "no such context", says: map[string]error{"kubectl": errors.New("error: context \"admin@lab\" does not exist")}, state: Broken, area: "lab", text: "no context admin@lab", fix: "get-contexts"},
		{name: "a cluster that's down", says: map[string]error{"kubectl": errors.New("connection refused")}, state: Broken, area: "lab", text: "connection refused", fix: "get nodes"},
		{name: "no Trivy Operator", says: map[string]error{"kubectl --context admin@lab --request-timeout=15s get --raw": errors.New("Error from server (NotFound): the server could not find the requested resource")}, state: Warning, area: "lab", text: "no Trivy Operator", fix: "install"},
		{name: "lists that can't be read", says: map[string]error{"kubectl --context admin@lab --request-timeout=15s get --raw": errors.New("Error from server (Forbidden)")}, state: Warning, area: "lab", text: "Forbidden", fix: "list sbomreports"},
		{name: "no lists yet", prints: map[string]string{"kubectl --context admin@lab --request-timeout=15s get --raw": `{"items":[]}`}, state: Warning, area: "lab", text: "hasn't made any", fix: "SBOM"},
		{name: "a source that's down", says: map[string]error{Sites["OSV"]: errors.New("it answered 504")}, state: Warning, area: "sources", text: "OSV can't be reached: it answered 504", fix: "network"},
		{name: "never checked", change: func(p *Patient) { p.Checked = time.Time{} }, state: Warning, area: "checks", text: "nothing has been checked", fix: "smm check"},
		{name: "not checked lately", change: func(p *Patient) { p.Checked = noon.Add(-50 * time.Hour) }, state: Warning, area: "checks", text: "50 hours ago", fix: "every-morning"},
		{name: "left over", change: func(p *Patient) { p.Pending = 3 }, state: Warning, area: "checks", text: "3 CVEs", fix: "daily_limit"},
		{name: "a newer database", change: func(p *Patient) { p.Store = errors.New("it was made by a newer smm") }, state: Broken, area: "checks", text: "newer smm", fix: "install"},
		{name: "a misspelt setting", change: func(p *Patient) { p.Problem = errors.New("claude.modle isn't a setting. Did you mean claude.model?") }, state: Broken, area: "settings", text: "claude.model?", fix: "config.yaml"},
		{name: "no settings", change: func(p *Patient) { p.File += ".gone" }, state: Broken, area: "settings", text: "no settings file", fix: "config init"},
		{name: "no systems", change: func(p *Patient) { p.Profile.Systems = nil }, state: Broken, area: "settings", text: "no systems", fix: "config add"},
		{name: "a database that others can read", change: func(p *Patient) { _ = os.Chmod(p.Dir, 0o755) }, state: Warning, area: "checks", text: "others on this machine", fix: "chmod 700"},
	} {
		p := patient(t, everything)
		if tt.change != nil {
			tt.change(&p)
		}
		var wrong []Finding
		for _, f := range Examine(t.Context(), p, well(tt.says, tt.prints)) {
			if f.State != Fine {
				wrong = append(wrong, f)
			}
		}
		if len(wrong) != 1 || wrong[0].State != tt.state || wrong[0].Area != tt.area || !strings.Contains(wrong[0].Text, tt.text) || !strings.Contains(wrong[0].Fix, tt.fix) {
			t.Errorf("%s: found %+v", tt.name, wrong)
		}
	}
}

// A login that belongs to another profile would be the wrong account.
func TestEachProfileHasItsOwnLogin(t *testing.T) {
	p := patient(t, `{name: here, machine: local}`)
	dir := t.TempDir()
	t.Setenv("SMM_CLAUDE_CONFIG_DIR", dir)
	var err error
	if p.Profile, err = config.Load(p.File, ""); err != nil {
		t.Fatal(err)
	}
	o := well(nil, nil)
	run := o.Run
	asked := 0
	o.Run = func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		if name == "claude" {
			asked++
			if len(env) != 1 || env[0] != "CLAUDE_CONFIG_DIR="+dir {
				t.Errorf("asked with %q", env)
			}
		}
		return run(ctx, env, name, args...)
	}
	Examine(t.Context(), p, o)
	if asked != 2 {
		t.Errorf("asked %d times", asked)
	}
}

func TestRedact(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	p := config.Profile{Name: "acme-prod", Systems: []config.System{
		{Name: "shop", Cluster: "admin@shop-eu.acme.example"}, {Name: "web", Machine: "web1"}, {Name: "here", Machine: "local"},
	}}
	in := []Finding{
		{"settings", Broken, "profile acme-prod in " + home + "/.config/smm/config.yaml", ""},
		{"shop", Broken, "admin@shop-eu.acme.example: dial tcp 10.1.2.3:6443 on api.shop.internal", "try: kubectl --context admin@shop-eu.acme.example get nodes"},
		{"web", Broken, "bob@corp.example can't reach web1. See https://github.com/x/y, a website", "try: ssh web1"},
	}
	var all strings.Builder
	for _, f := range Redact(in, p) {
		all.WriteString(f.Area + " | " + f.Text + " | " + f.Fix + "\n")
	}
	got := all.String()
	for _, secret := range []string{"acme", "shop", "web1", home, "10.1.2.3", "internal", "bob", "corp"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q is still in:\n%s", secret, got)
		}
	}
	for _, kept := range []string{"~/.config/smm/config.yaml", "system-1", "system-2", "https://github.com/x/y", "a website", "kubectl --context system-1 get nodes"} {
		if !strings.Contains(got, kept) {
			t.Errorf("no %q in:\n%s", kept, got)
		}
	}
	if !strings.Contains(in[1].Text, "shop-eu") {
		t.Error("it changed what it was given")
	}
}
