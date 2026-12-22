package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/doctor"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// fresh is a machine with no settings yet.
func fresh(t *testing.T) (file string) {
	t.Helper()
	dir := t.TempDir()
	file = filepath.Join(dir, "smm", "config.yaml")
	t.Setenv("SMM_CONFIG", file)
	t.Setenv("XDG_STATE_HOME", dir)
	return file
}

func answering(t *testing.T, answers string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	outside := doctor.Outside{
		Now:   func() time.Time { return noon },
		Reach: func(context.Context, string) error { return nil },
		Run: func(_ context.Context, _ []string, name string, args ...string) (string, error) {
			switch line := name + " " + strings.Join(args, " "); {
			case strings.Contains(line, "get-contexts"):
				return "admin@lab\nadmin@work\n", nil
			case strings.HasPrefix(line, "claude auth"):
				return `{"loggedIn":true}`, nil
			case name == "ssh":
				return "", errors.New("Connection refused")
			}
			return "", nil
		},
	}
	code = Run(t.Context(), &App{In: strings.NewReader(answers), Out: &out, Err: &errs, Ask: answers != "", Version: "1.2.3", Outside: outside}, args)
	return code, out.String(), errs.String()
}

func TestInit(t *testing.T) {
	file := fresh(t)
	code, out, errs := answering(t, "y\ny\n\nssh:web1\nnonsense\nacme/shop:1\nssh:web1\n\n\ny\n", "config", "init")
	if code != ExitOK || errs != "" {
		t.Fatalf("exit %d: %s\n%s", code, errs, out)
	}
	for _, want := range []string{"Check this machine? [Y/n]", "admin@work? [y/N]", `"nonsense" isn't a system`, "there's already one called web1", "smm doctor"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	_, out, _ = answering(t, "", "config", "list")
	for _, want := range []string{"Profile personal", "this-machine         this machine", "admin@lab            cluster admin@lab", "web1                 machine web1", "acme/shop:1          image acme/shop:1"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "admin@work") {
		t.Errorf("it added one that was turned down:\n%s", out)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the file: %v, %v", info, err)
	}
	if code, _, errs := answering(t, "y\n", "config", "init"); code != ExitError || !strings.Contains(errs, "already has a profile personal") {
		t.Errorf("again: exit %d, %s", code, errs)
	}
}

func TestInitWritesNothingUntilTheEnd(t *testing.T) {
	for name, answers := range map[string]string{"left halfway": "y\ny\n", "said no": "y\nn\nn\n\n\nn\n", "nothing to check": "n\nn\nn\n\n", "a folder that isn't there": "y\nn\nn\n\n/nowhere/at/all\n"} {
		file := fresh(t)
		if code, _, errs := answering(t, answers, "config", "init"); code != ExitError || errs == "" {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
		if _, err := os.Stat(file); err == nil {
			t.Errorf("%s: it wrote a file", name)
		}
	}
	fresh(t)
	if code, _, errs := answering(t, "", "config", "init"); code != ExitError || !strings.Contains(errs, "needs a terminal") {
		t.Errorf("with nobody there: exit %d, %s", code, errs)
	}
}

func TestConfigChanges(t *testing.T) {
	file := fresh(t)
	dir := t.TempDir()
	for _, args := range [][]string{
		{"add", "laptop", "local", "-p", "home"}, {"add", "app", dir, "-p", "home"}, {"add", "shop", "acme/shop:1", "-p", "work"},
		{"set", "claude.model", "opus", "-p", "home"}, {"set", "keep.runs", "30d", "--defaults"}, {"set", "claude.parallel", "3", "-p", "work"}, {"unset", "claude.parallel", "-p", "work"},
		{"remove", "laptop", "-p", "home"},
	} {
		if code, out, errs := answering(t, "", append([]string{"config"}, args...)...); code != ExitOK || out+errs != "" {
			t.Fatalf("%v: exit %d, %q, %q", args, code, out, errs)
		}
	}
	_, out, _ := answering(t, "", "config", "list", "--json", "-p", "home")
	var got struct {
		File, Profile string
		Systems       []struct{ Name, Repo string }
		Settings      []struct{ Key, Value, From, Env string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.File != file || got.Profile != "home" || len(got.Systems) != 1 || got.Systems[0].Repo != dir {
		t.Errorf("%v:\n%s", err, out)
	}
	from := map[string]string{}
	for _, s := range got.Settings {
		from[s.Key] = s.Value + " from " + s.From
	}
	if from["claude.model"] != "opus from profile home" || from["keep.runs"] != "30d from defaults" || from["claude.parallel"] != "8 from built in" {
		t.Errorf("got %v", from)
	}
	for _, tt := range []struct {
		want string
		args []string
	}{
		{"Did you mean claude.model?", []string{"set", "model", "opus", "-p", "home"}},
		{"from 1 to 16", []string{"set", "claude.parallel", "99", "-p", "home"}},
		{"no system called nas", []string{"remove", "nas", "-p", "home"}},
		{"say which profile", []string{"set", "claude.model", "opus"}},
		{"isn't a system", []string{"add", "x", "nonsense", "-p", "home"}},
	} {
		if code, _, errs := answering(t, "", append([]string{"config"}, tt.args...)...); code != ExitError || !strings.Contains(errs, tt.want) {
			t.Errorf("%v: exit %d, %s", tt.args, code, errs)
		}
	}
}

// R6, UAT 1.15: what one profile found is never in another's answer.
func TestProfilesNeverMix(t *testing.T) {
	file := fresh(t)
	for _, args := range [][]string{{"add", "web", "ssh:web1", "-p", "home"}, {"add", "shop", "acme/shop:1", "-p", "work"}} {
		if code, _, errs := answering(t, "", append([]string{"config"}, args...)...); code != ExitOK {
			t.Fatal(errs)
		}
	}
	for _, p := range []string{"home", "work"} {
		st, err := store.Open(filepath.Join(filepath.Dir(filepath.Dir(file)), "smm", p))
		must(t, err)
		_, err = st.Save(t.Context(), store.CVE{ID: "CVE-2031-" + p, Title: "in " + p, Published: "2031-01-09"},
			[]store.Verdict{{System: p + "-system", Source: p, Verdict: assess.Affected, Urgency: assess.Urgent, Software: p + "-software", Detail: []byte(`{}`)}}, noon)
		must(t, err)
		run, err := st.Start(t.Context(), noon, noon)
		must(t, err)
		must(t, st.Finish(store.Run{ID: run, Finished: noon, Since: noon}))
		must(t, st.Close())
	}
	for p, other := range map[string]string{"home": "work", "work": "home"} {
		for _, c := range []string{"status", "history"} {
			_, out, errs := typed(t, noon, c, "-p", p)
			if errs != "" || !strings.Contains(out, p+"-software") || strings.Contains(out, other) {
				t.Errorf("%s of %s: %s\n%s", c, p, errs, out)
			}
		}
	}
}

func TestDoctor(t *testing.T) {
	fresh(t)
	code, out, _ := answering(t, "", "doctor")
	if code != ExitAction || !strings.Contains(out, "✗ there's no settings file\n    Fix: run: smm config init") {
		t.Errorf("with no settings: exit %d\n%s", code, out)
	}
	if code, _, errs := answering(t, "", "config", "add", "here", "local", "-p", "home"); code != ExitOK {
		t.Fatal(errs)
	}
	if code, out, _ := answering(t, "", "doctor"); code != ExitOK || !strings.Contains(out, "It works, with 1 to know about") || !strings.Contains(out, "! nothing has been checked yet") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if code, _, errs := answering(t, "", "config", "add", "payroll", "ssh:payroll.acme.example", "-p", "home"); code != ExitOK {
		t.Fatal(errs)
	}
	code, out, _ = answering(t, "", "doctor", "--redact", "--json")
	var got struct{ Findings []doctor.Finding }
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != ExitAction || strings.Contains(out, "payroll") || strings.Contains(out, "acme") {
		t.Errorf("exit %d, %v\n%s", code, err, out)
	}
}

func TestTheServersToken(t *testing.T) {
	dir := t.TempDir()
	for name, tt := range map[string]struct {
		content, want string
		ok            bool
	}{
		"long enough": {"  0123456789abcdef0123456789abcdef\n", "0123456789abcdef0123456789abcdef", true},
		"too short":   {"hunter2", "", false},
	} {
		file := filepath.Join(dir, name)
		must(t, os.WriteFile(file, []byte(tt.content), 0o600))
		got, err := readToken(file)
		if got != tt.want || (err == nil) != tt.ok {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	if got, err := readToken(""); got != "" || err != nil {
		t.Errorf("none: %q, %v", got, err)
	}
}
