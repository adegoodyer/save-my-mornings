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
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// A profile logs in to a server. The same commands then show and change what the server
// knows, as somebody would type them. Another profile stays local.
func TestAProfileReadsFromTheServerAfterLogin(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "config.yaml")
	must(t, os.WriteFile(settings, []byte("profiles:\n  personal:\n    systems: []\n  server:\n    systems: []\n"), 0o600))
	t.Setenv("SMM_CONFIG", settings)
	t.Setenv("SMM_LOGIN_DIR", filepath.Join(dir, "login"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	t.Setenv("SMM_SERVER", "")
	t.Setenv("SMM_SERVER_TOKEN", "")

	// the server, with a collector that has an open entry
	st, err := store.Open(filepath.Join(dir, "server"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	ctx := t.Context()
	must(t, st.Invite(ctx, "web", "code", noon, noon.Add(time.Hour)))
	_, err = st.Join(ctx, "code", "key", noon)
	must(t, err)
	detail, _ := json.Marshal(map[string]string{"reason": "it's in range"})
	_, err = st.Save(ctx, store.CVE{ID: "CVE-2031-1001", Title: "a fault in curl", Published: "2031-01-09", Record: "r"},
		[]store.Verdict{{CVE: "CVE-2031-1001", System: "web", Source: "web", Verdict: assess.Affected, Urgency: assess.Soon, Software: "curl", Packages: "curl 8.0", Detail: detail}}, noon)
	must(t, err)
	id, err := st.Start(ctx, noon, noon.Add(-time.Hour))
	must(t, err)
	must(t, st.Finish(store.Run{ID: id, Started: noon, Since: noon.Add(-time.Hour), Finished: noon, Systems: 1}))
	p, err := config.Load(filepath.Join(dir, "none.yaml"), "")
	must(t, err)
	const token = "0123456789abcdef0123456789abcdef"
	s := &server.Server{Store: st, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return noon }, Version: "1.2.3",
		Status: func(ctx context.Context, at time.Time) (any, error) { return Load(ctx, st, 25*time.Hour, at) }}
	s.History, s.Mute, s.Unmute = serverCommands(st, p, &App{Now: func() time.Time { return noon }})
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	tokenFile := filepath.Join(dir, "token")
	must(t, os.WriteFile(tokenFile, []byte(token+"\n"), 0o600))
	wrong := filepath.Join(dir, "wrong")
	must(t, os.WriteFile(wrong, []byte(strings.Repeat("x", 32)), 0o600))

	if code, _, errs := typed(t, noon, "login", url, "-p", "server", "--token-file", wrong); code != ExitError || !strings.Contains(errs, "refused the token") {
		t.Errorf("a wrong token: exit %d, %s", code, errs)
	}
	if code, out, errs := typed(t, noon, "login", url, "-p", "server", "--token-file", tokenFile); code != ExitOK || !strings.Contains(out, "The server profile now reads from it") {
		t.Fatalf("login: exit %d, %s%s", code, out, errs)
	}
	if info, err := os.Stat(filepath.Join(dir, "login", "server.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the login's file: %v, %v", info, err)
	}

	if code, out, _ := typed(t, noon, "status", "-p", "server"); code != ExitAction || !strings.Contains(out, "curl") || !strings.Contains(out, "web") {
		t.Errorf("status from the server: exit %d\n%s", code, out)
	}
	if code, out, errs := typed(t, noon, "status", "-p", "personal"); code != ExitError || strings.Contains(out, "curl") || !strings.Contains(errs, "has no systems") {
		t.Errorf("the other profile should stay local: exit %d, %s", code, errs)
	}
	if code, _, errs := typed(t, noon, "check", "-p", "server"); code != ExitError || !strings.Contains(errs, "checks its collectors every hour") {
		t.Errorf("check on a logged-in profile: exit %d, %s", code, errs)
	}
	if code, out, errs := typed(t, noon, "history", "CVE-2031-1001", "-p", "server"); code != ExitOK || !strings.Contains(out, "curl") {
		t.Errorf("history from the server: exit %d, %s%s", code, out, errs)
	}
	if code, out, _ := typed(t, noon, "history", "-p", "server", "--json"); code != ExitOK || !json.Valid([]byte(out)) {
		t.Errorf("history as JSON: exit %d, %s", code, out)
	}
	if code, _, errs := typed(t, noon, "mute", "curl", "db", "-p", "server"); code != ExitError || !strings.Contains(errs, "isn't a machine that reports to this server") {
		t.Errorf("muting on a machine the server doesn't know: exit %d, %s", code, errs)
	}
	if code, out, errs := typed(t, noon, "mute", "CVE-2031-1001", "-p", "server", "--for", "7d", "--reason", "waiting"); code != ExitOK || !strings.Contains(out, "Muted until") {
		t.Fatalf("mute on the server: exit %d, %s%s", code, out, errs)
	}
	if mutes, _ := st.Mutes(ctx, noon); len(mutes) != 1 {
		t.Errorf("the server's mutes: %+v", mutes)
	}
	if code, out, errs := typed(t, noon, "unmute", "CVE-2031-1001", "-p", "server"); code != ExitOK || !strings.Contains(out, "It's shown again") {
		t.Errorf("unmute on the server: exit %d, %s%s", code, out, errs)
	}

	// the smm server commands use the login of the profile in use
	t.Setenv("SMM_PROFILE", "server")
	if code, out, errs := typed(t, noon, "server", "collectors"); code != ExitOK || !strings.Contains(out, "web") {
		t.Errorf("server collectors with the login: exit %d, %s%s", code, out, errs)
	}
	t.Setenv("SMM_PROFILE", "")

	if code, out, _ := typed(t, noon, "logout", "-p", "server"); code != ExitOK || !strings.Contains(out, "Logged out") {
		t.Errorf("logout: exit %d, %s", code, out)
	}
	if code, _, errs := typed(t, noon, "logout", "-p", "server"); code != ExitError || !strings.Contains(errs, "isn't logged in") {
		t.Errorf("logging out twice: exit %d, %s", code, errs)
	}

	// typed in or piped
	var out, errs bytes.Buffer
	code := Run(t.Context(), &App{In: strings.NewReader(token + "\n"), Out: &out, Err: &errs, Version: "1.2.3", Now: func() time.Time { return noon }}, []string{"login", url, "-p", "server"})
	if code != ExitOK {
		t.Errorf("a piped token: exit %d, %s%s", code, out.String(), errs.String())
	}
}

func TestExplainOnTheServerPicksItsMachines(t *testing.T) {
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	explain := serverExplain(triage.Engine{}, st)
	if _, err := explain(t.Context(), "CVE-2031-1", nil); err == nil || !strings.Contains(err.Error(), "no collector has reported") {
		t.Errorf("with no collectors: %v", err)
	}
	ctx := t.Context()
	must(t, st.Invite(ctx, "web", "code", noon, noon.Add(time.Hour)))
	_, err = st.Join(ctx, "code", "key", noon)
	must(t, err)
	must(t, st.Report(ctx, store.Report{Collector: "web", At: noon, Machine: "@@end\n"}))
	if _, err := explain(t.Context(), "CVE-2031-1", []string{"db"}); err == nil || !strings.Contains(err.Error(), "db isn't a machine that reports to this server") {
		t.Errorf("a machine it doesn't know: %v", err)
	}
}

// A package list from CI, as somebody would type it: invite, join once with a file, upload.
func TestUploadingAPackageList(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "server"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	const token = "0123456789abcdef0123456789abcdef"
	s := &server.Server{Store: st, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return noon }, Version: "1.2.3"}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	t.Setenv("SMM_SERVER", url)
	t.Setenv("SMM_SERVER_TOKEN", token)
	t.Setenv("SMM_COLLECTOR_FILE", "")
	t.Setenv("SMM_LOGIN_DIR", filepath.Join(dir, "login"))
	t.Setenv("SMM_CONFIG", filepath.Join(dir, "none.yaml"))

	_, out, _ := typed(t, noon, "server", "invite", "shop-api")
	code := regexp.MustCompile(`smm(-[0-9A-Z]{4}){4}`).FindString(out)
	keyFile := filepath.Join(dir, "shop-api.json")
	if c, out, errs := typed(t, noon, "collector", "join", url, code, "--file", keyFile); c != ExitOK {
		t.Fatalf("join: exit %d, %s%s", c, out, errs)
	}
	bad := filepath.Join(dir, "bad.json")
	must(t, os.WriteFile(bad, []byte(`{"bomFormat":"SPDX"}`), 0o600))
	if c, _, errs := typed(t, noon, "upload", bad, "--file", keyFile); c != ExitError || !strings.Contains(errs, "isn't a CycloneDX document") {
		t.Errorf("a list that isn't CycloneDX: exit %d, %s", c, errs)
	}
	if c, out, errs := typed(t, noon, "upload", "../collect/testdata/cyclonedx-syft.json", "--file", keyFile); c != ExitOK || !strings.Contains(out, "packages to "+url+" as shop-api") {
		t.Fatalf("upload: exit %d, %s%s", c, out, errs)
	}
	if r, err := st.LatestReport(t.Context(), "shop-api"); err != nil || r.Kind != store.KindUpload || r.Version != "1.2.3" {
		t.Errorf("kept: %+v, %v", r.Kind, err)
	}
	if c, out, _ := typed(t, noon.Add(time.Hour), "server", "collectors"); c != ExitOK || !strings.Contains(out, "package list uploaded 60 minutes ago") {
		t.Errorf("collectors:\n%s", out)
	}
}

// smm server status ends with what's wrong with smm itself and what to do about it.
func TestServerStatusShowsProblemsWithSmmItself(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "server"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	ctx := t.Context()
	must(t, st.Invite(ctx, "web", "code", noon, noon.Add(time.Hour)))
	_, err = st.Join(ctx, "code", "key", noon)
	must(t, err)
	later := noon.Add(48 * time.Hour)
	id, err := st.Start(ctx, later, later.Add(-time.Hour))
	must(t, err)
	must(t, st.Finish(store.Run{ID: id, Started: later, Since: later.Add(-time.Hour), Finished: later}))
	const token = "0123456789abcdef0123456789abcdef"
	s := &server.Server{Store: st, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return later }, Version: "1.2.3",
		Status: func(ctx context.Context, at time.Time) (any, error) { return Load(ctx, st, 25*time.Hour, at) }}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	t.Setenv("SMM_SERVER", strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	t.Setenv("SMM_SERVER_TOKEN", token)
	if code, out, errs := typed(t, later, "server", "status"); code != ExitOK || !strings.Contains(out, "smm itself") || !strings.Contains(out, "web hasn't reported since") || !strings.Contains(out, "To fix it: On that machine") {
		t.Errorf("server status: exit %d\n%s%s", code, out, errs)
	}
}
