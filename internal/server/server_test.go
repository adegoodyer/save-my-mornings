package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

var noon = time.Date(2031, 1, 10, 12, 0, 0, 0, time.UTC)

// news is the CVE list, which remembers what it was asked for.
type news struct {
	mu      sync.Mutex
	records []cve.Record
	down    error
	asked   [][2]time.Time
}

func (n *news) Changes(_ context.Context, since, now time.Time, use func(cve.Record)) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.asked = append(n.asked, [2]time.Time{since, now})
	for _, r := range n.records {
		use(r)
	}
	return n.down
}

func record(id, state string, published time.Time) cve.Record {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.State, r.CVEMetadata.DatePublished = id, state, published.Format(time.RFC3339)
	return r
}

func newServer(t *testing.T, n *news, clock *time.Time) *Server {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &Server{Store: st, News: n, Every: time.Hour, CatchUp: 48 * time.Hour, KeepRuns: 90 * 24 * time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return *clock }, Version: "1.2.3",
		Status: func(context.Context, time.Time) (any, error) { return map[string]int{"open": 2}, nil }}
}

func TestEachRunCarriesOn(t *testing.T) {
	clock := noon
	n := &news{records: []cve.Record{
		record("CVE-2031-1", "PUBLISHED", noon.Add(-time.Hour)), record("CVE-2031-2", "PUBLISHED", noon.Add(-72*time.Hour)), // before the catch-up
		record("CVE-2031-3", "REJECTED", noon.Add(-time.Hour)),
	}}
	s := newServer(t, n, &clock)
	r, err := s.Once(t.Context())
	if err != nil || r.Published != 1 || !r.Since.Equal(noon.Add(-48*time.Hour)) {
		t.Fatalf("the first run: %+v, %v", r, err)
	}
	clock = noon.Add(time.Hour)
	if r, err := s.Once(t.Context()); err != nil || !r.Since.Equal(noon) {
		t.Errorf("the next run should start where the last one ended: %+v, %v", r, err)
	}
	runs, err := s.Store.Runs(t.Context(), 5)
	if err != nil || len(runs) != 2 {
		t.Errorf("runs kept: %d, %v", len(runs), err)
	}
}

// Without the news nothing is known, so the next run looks back as far as the last good one.
func TestAFailedRunIsWrittenDown(t *testing.T) {
	clock := noon
	n := &news{down: errors.New("the CVE list's changes for 2031-01-10: timeout")}
	s := newServer(t, n, &clock)
	if _, err := s.Once(t.Context()); err == nil {
		t.Fatal("no error")
	}
	runs, err := s.Store.Runs(t.Context(), 1)
	if err != nil || len(runs) != 1 || !strings.Contains(runs[0].Error, "timeout") {
		t.Fatalf("got %+v, %v", runs, err)
	}
	n.down = nil
	clock = noon.Add(time.Hour)
	if r, err := s.Once(t.Context()); err != nil || !r.Since.Equal(noon.Add(time.Hour-48*time.Hour)) {
		t.Errorf("after a failure: %+v, %v", r, err)
	}
}

func get(t *testing.T, h http.Handler, path, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%s can be cached", path)
	}
	return w.Code, body
}

// What the API shows is a list of weak spots, so nobody gets it without the token.
func TestTheAPIWantsTheToken(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	const token = "0123456789abcdef0123456789abcdef"
	for _, tt := range []struct {
		name, server, sent string
		want               int
	}{
		{"no token was given to the server", "", token, http.StatusForbidden},
		{"none sent", token, "", http.StatusUnauthorized},
		{"the wrong one", token, strings.Repeat("x", 32), http.StatusUnauthorized},
		{"the right one", token, token, http.StatusOK},
	} {
		s.Token = tt.server
		if code, body := get(t, s.Handler(), "/api/v1/status", tt.sent); code != tt.want || code == http.StatusOK && body["open"] != 2.0 {
			t.Errorf("%s: got %d, %v", tt.name, code, body)
		}
	}
	if code, _ := get(t, s.Handler(), "/healthz", ""); code != http.StatusOK {
		t.Errorf("the health check wants a token: %d", code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("a POST got %d", w.Code)
	}
}

func TestHealth(t *testing.T) {
	clock := noon
	n := &news{down: errors.New("timeout")}
	s := newServer(t, n, &clock)
	s.Token = strings.Repeat("t", 32)
	if code, body := get(t, s.Handler(), "/healthz", ""); code != http.StatusOK || body["last_run"] != nil || body["version"] != "1.2.3" {
		t.Errorf("before a run: %d, %v", code, body)
	}
	if code, _ := get(t, s.Handler(), "/api/v1/runs/latest", s.Token); code != http.StatusServiceUnavailable {
		t.Errorf("the latest run, before there was one: %d", code)
	}
	_, _ = s.Once(t.Context())
	code, body := get(t, s.Handler(), "/healthz", "")
	if code != http.StatusOK || body["last_run_error"] != "timeout" {
		t.Errorf("after a failed run it still answers, and says so: %d, %v", code, body)
	}
	if code, body := get(t, s.Handler(), "/api/v1/runs/latest", s.Token); code != http.StatusOK || body["error"] != "timeout" {
		t.Errorf("the latest run: %d, %v", code, body)
	}
}

func TestItRunsAndStops(t *testing.T) {
	clock := noon
	n := &news{}
	s := newServer(t, n, &clock)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, "127.0.0.1:0") }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n.mu.Lock()
		ran := len(n.asked)
		n.mu.Unlock()
		if ran > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("it stopped with %v", err)
	}
	if len(n.asked) != 1 {
		t.Errorf("it ran %d times", len(n.asked))
	}
	s.Every = time.Second
	if err := s.Run(t.Context(), "127.0.0.1:0"); err == nil || !strings.Contains(err.Error(), "less than a minute") {
		t.Errorf("got %v", err)
	}
}
