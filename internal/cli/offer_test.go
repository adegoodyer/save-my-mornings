package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

const wiki = "homelab: docs/wiki, container nginx"

// secretly is a kubectl for a cluster whose nginx has its settings in a Secret. It logs what it's asked.
func secretly(t *testing.T, image string) (collect.Clusters, func() string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
echo "$*" >> '` + dir + `/log'
case "$*" in
"--context mine get pods "*) echo '{"items":[{"metadata":{"name":"wiki-0","namespace":"docs","ownerReferences":[{"kind":"StatefulSet","name":"wiki"}]},"spec":{"containers":[{"name":"nginx","image":"` + image + `","volumeMounts":[{"name":"c","mountPath":"/etc/nginx/conf.d"}]}],"volumes":[{"name":"c","secret":{"secretName":"conf"}}]},"status":{"phase":"Running"}}]}' ;;
"--context mine get secret conf "*) echo '{"data":{"w.conf":"bGlzdGVuIDQ0MyBxdWljOwpzZWNyZXRfa2V5IGh1bnRlcjI7Cg=="}}' ;;
*) echo "error: context was not found" >&2; exit 1 ;;
esac
`
	must(t, os.WriteFile(dir+"/kubectl", []byte(script), 0o700))
	return collect.Clusters{Command: dir + "/kubectl"}, func() string { b, _ := os.ReadFile(dir + "/log"); return string(b) }
}

// inWiki is a world with one container in a cluster.
type inWiki struct{ world }

func (inWiki) Read(_ context.Context, s config.System) ([]triage.Found, []string, error) {
	return []triage.Found{{From: s, Inventory: collect.Inventory{Name: wiki, OS: "debian 13", Packages: []collect.Package{{Type: "deb", Name: "nginx", Version: "1.26.3-3"}}}}}, nil, nil
}

func TestExplainReadsASecretWithYourAccess(t *testing.T) {
	for _, tt := range []struct {
		name, typed string
		want, not   []string
		read        bool
	}{
		{"yes to both", "y\ny\n", []string{"Check nginx's listen setting on homelab: docs/wiki (nginx) now?", "from secret conf", "listen 443 quic", "Send that to Claude?", "affected\n"}, []string{"hunter2"}, true},
		{"read but not sent", "y\nn\n", []string{"Send that to Claude?"}, []string{"  affected\n"}, true},
		{"no", "n\n", nil, []string{"Send that"}, false},
	} {
		kube, log := secretly(t, "nginx:1.26")
		path := filepath.Join(t.TempDir(), "config.yaml")
		must(t, os.WriteFile(path, []byte("profiles:\n  home:\n    systems:\n      - {name: homelab, cluster: mine}\n"), 0o600))
		t.Setenv("SMM_CONFIG", path)
		t.Setenv("SMM_LOGIN_DIR", t.TempDir())
		var out, errs bytes.Buffer
		w := inWiki{world{title: "Overflow in nginx", verdict: "not_sure", check: "setting nginx listen"}}
		app := &App{In: strings.NewReader(tt.typed), Out: &out, Err: &errs, Ask: true, Clusters: kube, Engine: func(_ config.Profile, say func(string, ...any)) (triage.Engine, error) {
			return triage.Engine{Sources: w, Reader: w, Model: w, Names: w, Parallel: 1, Say: say}, nil
		}}
		if code := Run(t.Context(), app, []string{"explain", "CVE-2031-1", "homelab"}); code != ExitAction {
			t.Errorf("%s: exit %d, %s", tt.name, code, errs.String())
		}
		for _, s := range tt.want {
			if !strings.Contains(out.String(), s) {
				t.Errorf("%s: no %q in:\n%s%s", tt.name, s, out.String(), errs.String())
			}
		}
		for _, s := range tt.not {
			if strings.Contains(out.String(), s) {
				t.Errorf("%s: %q shouldn't be in:\n%s", tt.name, s, out.String())
			}
		}
		if got := strings.Contains(log(), "secret"); got != tt.read {
			t.Errorf("%s: it read a Secret: %t", tt.name, got)
		}
	}
}

// 3.7: the server can't read the Secret, somebody with access can and then the server knows.
func TestExplainTellsTheServerWhatItRead(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "server"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	ctx := t.Context()
	must(t, st.Invite(ctx, "homelab", "code", noon, noon.Add(time.Hour)))
	_, err = st.Join(ctx, "code", "key", noon)
	must(t, err)
	in := collect.Inventory{Name: "docs/wiki, container nginx", OS: "debian 13", Packages: []collect.Package{{Type: "deb", Name: "nginx", Version: "1.26.3-3"}},
		Context: []assess.Fact{{Kind: "os", Text: "debian 13, in container image nginx:1.26"}}}
	b, err := json.Marshal(server.Containers{Containers: []collect.Inventory{in}})
	must(t, err)
	must(t, st.Report(ctx, store.Report{Collector: "homelab", At: noon, Kind: store.KindCluster, Containers: string(b)}))

	const token = "0123456789abcdef0123456789abcdef"
	now := func() time.Time { return noon }
	w := world{title: "Overflow in nginx", verdict: "not_sure", check: "setting nginx listen"}
	reports := server.Reader{Store: st, Now: now}
	engine := triage.Engine{Sources: w, Reader: reports, Told: reports.Told, Model: w, Names: w, Parallel: 1, Say: func(string, ...any) {}}
	s := &server.Server{Store: st, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: now, Explain: serverExplain(engine, st)}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	t.Setenv("SMM_CONFIG", filepath.Join(dir, "none.yaml"))
	t.Setenv("SMM_LOGIN_DIR", filepath.Join(dir, "login"))
	name, err := profileName("")
	must(t, err)
	file, err := loginFile(name)
	must(t, err)
	must(t, os.MkdirAll(filepath.Dir(file), 0o700))
	must(t, login{Server: url, Token: token}.save(file))

	run := func(kube collect.Clusters, typed string, args ...string) (string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		app := &App{In: strings.NewReader(typed), Out: &out, Err: &errs, Ask: true, Clusters: kube, Now: now}
		if code := Run(ctx, app, append([]string{"explain", "CVE-2031-1001"}, args...)); code != ExitAction {
			t.Fatalf("exit %d: %s%s", code, out.String(), errs.String())
		}
		return out.String(), errs.String()
	}
	remembered := func() string { return contextFor("", url, "homelab") }

	// a context for some other cluster, where the same name runs something else
	other, _ := secretly(t, "nginx:1.30")
	if _, errs := run(other, "y\nmine\ny\n"); !strings.Contains(errs, "runs nginx:1.26 there, but nginx:1.30") || remembered() != "" {
		t.Errorf("another cluster's answer: %q, remembered %q", errs, remembered())
	}
	kube, _ := secretly(t, "nginx:1.26")
	if _, errs := run(kube, "y\nwrong\n"); !strings.Contains(errs, "context was not found") || remembered() != "" {
		t.Errorf("a wrong context: %q, remembered %q", errs, remembered())
	}

	out, errs := run(kube, "y\nmine\ny\n")
	for _, want := range []string{"?  homelab: docs/wiki (nginx)  inconclusive", "Which kubectl context reaches homelab?", "Send that to " + url + ", which shows it to Claude?", "✗  homelab: docs/wiki (nginx)  affected"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s%s", want, out, errs)
		}
	}
	if remembered() != "mine" {
		t.Errorf("remembered %q", remembered())
	}
	// everybody who asks now gets that answer, without being asked anything
	out, _ = run(kube, "", wiki)
	if !strings.Contains(out, "affected\n") || strings.Contains(out, "[Y/n]") {
		t.Errorf("the next time:\n%s", out)
	}
}
