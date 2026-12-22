package cli

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// A collector joins, checks in, is listed and is removed, as somebody would type it.
func TestJoiningFromTheCommandLine(t *testing.T) {
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	const token = "0123456789abcdef0123456789abcdef"
	s := &server.Server{Store: st, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return noon }, Version: "1.2.3"}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Setenv("SMM_SERVER", srv.URL)
	t.Setenv("SMM_SERVER_TOKEN", token)
	t.Setenv("SMM_COLLECTOR_FILE", filepath.Join(dir, "smm", "collector.json"))

	// the server's address isn't https, which is only allowed for this machine
	srv.URL = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	t.Setenv("SMM_SERVER", srv.URL)

	code, out, errs := typed(t, noon, "server", "invite", "monitor")
	if code != ExitOK || errs != "" {
		t.Fatalf("invite: exit %d, %s", code, errs)
	}
	invite := regexp.MustCompile(`smm(-[0-9A-Z]{4}){4}`).FindString(out)
	if invite == "" || !strings.Contains(out, "smm collector join "+srv.URL+" "+invite) {
		t.Fatalf("invite said:\n%s", out)
	}
	if code, out, errs := typed(t, noon, "collector", "join", srv.URL, invite); code != ExitOK || !strings.Contains(out, "Joined "+srv.URL+" as monitor") {
		t.Fatalf("join: exit %d, %s%s", code, out, errs)
	}
	if info, err := os.Stat(filepath.Join(dir, "smm", "collector.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the key's file: %v, %v", info, err)
	}
	if code, _, errs := typed(t, noon, "collector", "join", srv.URL, invite); code != ExitError || !strings.Contains(errs, "joined a server already") {
		t.Errorf("joining twice: exit %d, %s", code, errs)
	}
	if code, out, errs := typed(t, noon, "collector", "check"); code != ExitOK || !strings.Contains(out, "knows this collector as monitor") {
		t.Errorf("check: exit %d, %s%s", code, out, errs)
	}
	if code, out, _ := typed(t, noon.Add(2*time.Hour), "server", "collectors"); code != ExitOK || !strings.Contains(out, "monitor") || !strings.Contains(out, "last heard from 2 hours ago") {
		t.Errorf("collectors:\n%s", out)
	}
	if code, out, errs := typed(t, noon, "server", "remove", "monitor"); code != ExitOK || !strings.Contains(out, "Removed monitor") {
		t.Errorf("remove: exit %d, %s%s", code, out, errs)
	}
	if code, _, errs := typed(t, noon, "collector", "check"); code != ExitError || !strings.Contains(errs, "was removed") {
		t.Errorf("after it was removed: exit %d, %s", code, errs)
	}
}

func TestServerCommandsRefuse(t *testing.T) {
	t.Setenv("SMM_COLLECTOR_FILE", filepath.Join(t.TempDir(), "collector.json"))
	for _, tt := range []struct {
		server, token string
		args          []string
		want          string
	}{
		{"", "t", []string{"server", "invite", "x"}, "which server?"},
		{"http://smm.example.com", "t", []string{"server", "invite", "x"}, "in the clear"},
		{"https://smm.example.com/api", "t", []string{"server", "collectors"}, "isn't a server's address"},
		{"https://smm.example.com", "", []string{"server", "remove", "x"}, "which token?"},
		{"", "", []string{"collector", "check"}, "hasn't joined a server"},
		{"", "", []string{"collector", "join", "http://smm.example.com", "smm-0000"}, "in the clear"},
	} {
		t.Setenv("SMM_SERVER", tt.server)
		t.Setenv("SMM_SERVER_TOKEN", tt.token)
		if code, _, errs := typed(t, noon, tt.args...); code != ExitError || !strings.Contains(errs, tt.want) {
			t.Errorf("%v: exit %d, %s", tt.args, code, errs)
		}
	}
}
