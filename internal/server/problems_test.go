package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/store"
)

func TestProblemsWithSmmItself(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token, s.Version = strings.Repeat("t", 32), "1.2.0"
	ctx := t.Context()
	for _, name := range []string{"web", "db", "shop-api", "fresh"} {
		joined(t, s, name)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Store.Report(ctx, store.Report{Collector: "web", At: noon, Version: "1.0.0", Machine: "@@end\n"}))
	must(s.Store.Report(ctx, store.Report{Collector: "db", At: noon, Version: "0.0.0-SNAPSHOT-abc", Machine: "@@end\n"}))
	must(s.Store.Report(ctx, store.Report{Collector: "shop-api", At: noon, Machine: "{}", Kind: store.KindUpload}))
	if ps, err := s.Problems(ctx); err != nil || len(ps) != 1 || ps[0].Key != "version:web:1.0.0" || !ps[0].Morning {
		t.Fatalf("at first, only the older release: %+v, %v", ps, err)
	}

	clock = noon.Add(30 * time.Hour) // web, db and fresh have gone quiet. The upload doesn't count
	_, _ = s.Store.Heard(ctx, hashOf("x"), clock)
	for i := range FailedRuns {
		id, err := s.Store.Start(ctx, clock.Add(time.Duration(i)*time.Hour), clock)
		must(err)
		must(s.Store.Finish(store.Run{ID: id, Started: clock.Add(time.Duration(i) * time.Hour), Since: clock, Finished: clock.Add(time.Duration(i)*time.Hour + time.Minute), Error: "the CVE list couldn't be reached"}))
	}
	s.Assessor = &Remote{}
	s.testFails, s.test = 2, SelfTest{At: clock, Error: "Not logged in"}
	ps, err := s.Problems(ctx)
	must(err)
	keys := map[string]string{}
	for _, p := range ps {
		keys[p.Key] = p.Title + " | " + p.Do
	}
	for _, want := range []string{"collector:web", "collector:db", "collector:fresh", "runs", "claude", "version:web:1.0.0"} {
		if keys[want] == "" {
			t.Errorf("missing %s: %v", want, keys)
		}
	}
	if keys["collector:shop-api"] != "" || len(keys) != 6 {
		t.Errorf("problems: %v", keys)
	}
	if !strings.Contains(keys["claude"], "claude setup-token") || !strings.Contains(keys["collector:web"], "systemctl status smm-collector") {
		t.Errorf("each says what to do: %v", keys)
	}

	code, body := call(t, s.Handler(), "GET", "/healthz", "", nil)
	if code != http.StatusOK || len(body["problems"].([]any)) != 6 {
		t.Errorf("healthz: %d, %v", code, body["problems"])
	}
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/problems", "", nil); code != http.StatusUnauthorized {
		t.Errorf("problems without the token: %d", code)
	}
}

func TestOlder(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{{"1.0.0", "1.2.0", true}, {"v1.10.0", "1.9.9", false}, {"1.2.0", "1.2.0", false}, {"sha-1e57762", "1.2.0", false}, {"1.0.0", "sha-1e57762", false}} {
		if got := older(tt.a, tt.b); got != tt.want {
			t.Errorf("older(%s, %s) = %v", tt.a, tt.b, got)
		}
	}
}

func TestTheHeartbeat(t *testing.T) {
	var beats atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { beats.Add(1) }))
	t.Cleanup(srv.Close)
	clock := noon
	n := &news{}
	s := newServer(t, n, &clock)
	s.Heartbeat = srv.URL + "/api/push/secrettoken"

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, "127.0.0.1:0") }()
	deadline := time.Now().Add(5 * time.Second)
	for beats.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run: %v", err)
	}
	if beats.Load() != 1 {
		t.Errorf("a run that finished should send one heartbeat: %d", beats.Load())
	}

	n.down = errors.New("the CVE list is down")
	beats.Store(0)
	ctx, cancel = context.WithCancel(t.Context())
	go func() { done <- s.Run(ctx, "127.0.0.1:0") }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run: %v", err)
	}
	if beats.Load() != 0 {
		t.Errorf("a run that failed sent a heartbeat")
	}

	var logs bytes.Buffer
	s.Log = slog.New(slog.NewTextHandler(&logs, nil))
	srv.Close()
	s.beat(t.Context())
	if !strings.Contains(logs.String(), "the heartbeat couldn't be sent") || strings.Contains(logs.String(), "secrettoken") {
		t.Errorf("an unreachable heartbeat: %s", logs.String())
	}
}

func TestABadHeartbeatAddressIsAProblemNotAStop(t *testing.T) {
	terraformNoise := "Initializing HCP Terraform...\n\nHCP Terraform has been successfully initialized!\nnull"
	for v, want := range map[string]bool{
		"none": true, "": true, "https://status.example.com/api/push/abc?status=up": true,
		terraformNoise: false, "http://status.example.com/api/push/abc": false, "status.example.com/api/push/abc": false,
		"https://status.example.com/api/push/abc\nnull": false,
	} {
		if _, ok := HeartbeatURL(v); ok != want {
			t.Errorf("HeartbeatURL(%q) = %v", v, ok)
		}
	}
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.BadHeartbeat = true
	ps, err := s.Problems(t.Context())
	if err != nil || len(ps) != 1 || ps[0].Key != "heartbeat" || !strings.Contains(ps[0].Do, "heartbeat.existingSecret") {
		t.Errorf("problems: %+v, %v", ps, err)
	}
}
