package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

func TestANodeTellsTheClustersCollector(t *testing.T) {
	var asked, puts atomic.Int32
	var down atomic.Bool
	fresh := func() *nodeDesk {
		return &nodeDesk{nodes: &collect.Nodes{}, say: func(string, ...any) {}, whose: func(_ context.Context, token string) (string, error) {
			asked.Add(1)
			switch {
			case down.Load():
				return "", errors.New("no answer")
			case token != "real":
				return "", collect.ErrNotANode
			}
			return "n1", nil
		}}
	}
	desk := fresh()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			puts.Add(1)
		}
		mu.Lock()
		h := desk.handler()
		mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	token := filepath.Join(t.TempDir(), "token")
	must(t, os.WriteFile(token, []byte("real\n"), 0o600))
	n := &reading{to: srv.URL + "/", tokenFile: token, client: srv.Client(), say: func(string, ...any) {}}
	r := collect.NodeReading{Kernel: "6.18.65", Arch: "x86_64", Loaded: []string{"tls"}}
	must(t, n.tell(t.Context(), r))
	must(t, n.tell(t.Context(), r))
	if puts.Load() != 1 || asked.Load() != 1 || !desk.nodes.Has("n1", r.Digest()) {
		t.Errorf("sent %d times, Kubernetes asked %d times", puts.Load(), asked.Load())
	}
	// the collector restarted, so it has forgotten
	mu.Lock()
	desk = fresh()
	mu.Unlock()
	must(t, n.tell(t.Context(), r))
	if puts.Load() != 2 {
		t.Errorf("sent %d times", puts.Load())
	}

	must(t, os.WriteFile(token, []byte("made up"), 0o600))
	if err := n.tell(t.Context(), r); err == nil || !strings.Contains(err.Error(), "isn't the token of a node's collector") {
		t.Errorf("a made-up token: %v", err)
	}
	down.Store(true)
	if err := n.tell(t.Context(), r); err == nil || !strings.Contains(err.Error(), "couldn't be asked") {
		t.Errorf("Kubernetes is down: %v", err)
	}
	for _, method := range []string{"GET /node/v1/reading/x", "PUT /node/v1/reading"} {
		m, path, _ := strings.Cut(method, " ")
		rec := httptest.NewRecorder()
		desk.handler().ServeHTTP(rec, httptest.NewRequest(m, path, strings.NewReader("{}")))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d", method, rec.Code)
		}
	}
	bad := httptest.NewRequest("PUT", "/node/v1/reading", strings.NewReader("not packed"))
	bad.Header.Set("Authorization", "Bearer real")
	rec := httptest.NewRecorder()
	desk.handler().ServeHTTP(rec, bad)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("not a reading: %d", rec.Code)
	}
}

func TestANodeKeepsTrying(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	must(t, os.WriteFile(token, []byte("real"), 0o600))
	var asks, reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asks.Add(1) < 4 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"known":true}`))
	}))
	t.Cleanup(srv.Close)
	var said atomic.Int32
	n := &reading{to: srv.URL, tokenFile: token, client: srv.Client(), every: time.Millisecond, look: time.Hour,
		say: func(string, ...any) { said.Add(1) },
		read: func(context.Context) (collect.NodeReading, error) {
			reads.Add(1)
			return collect.NodeReading{Kernel: "6"}, nil
		}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- n.run(ctx) }()
	for range 5000 {
		if asks.Load() > 6 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	must(t, <-done)
	if asks.Load() <= 6 || reads.Load() != 1 || said.Load() != 1 {
		t.Errorf("asked %d times, read %d times and complained %d times", asks.Load(), reads.Load(), said.Load())
	}
}

// A collector that has just started waits for its nodes, but not for ever.
func TestTheFirstReportWaitsForTheNodes(t *testing.T) {
	for name, silent := range map[string]bool{"they all report": false, "one never does": true} {
		t.Run(name, func(t *testing.T) {
			f := &fakeServer{}
			srv := httptest.NewServer(f)
			t.Cleanup(srv.Close)
			var ready atomic.Bool
			hold := time.Hour
			if silent {
				hold = 50 * time.Millisecond
			}
			c := &collecting{
				remote: remote{server: srv.URL, token: "k", client: srv.Client()}, say: func(string, ...any) {}, wait: "0s", look: time.Hour, retry: time.Millisecond,
				nodes: make(chan struct{}, 1), hold: hold, settle: 6 * time.Millisecond,
				cluster: func(context.Context) (collect.Cluster, error) {
					out := collect.Cluster{Systems: []collect.Inventory{{Name: "nodes"}}}
					if ready.Load() {
						out.Kernels = map[string]string{"nodes": "@@end\n"}
					} else {
						out.Waiting = []string{"n1"}
					}
					return out, nil
				},
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- c.run(ctx) }()
			reports := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.reports }
			if !silent {
				time.Sleep(30 * time.Millisecond)
				if n := reports(); n != 0 {
					t.Errorf("%d reports before the node's", n)
				}
				ready.Store(true)
				poke(c.nodes)
			}
			for range 5000 {
				if reports() > 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			must(t, <-done)
			if n := reports(); n != 1 || strings.Contains(string(f.report), `"kernels"`) == silent {
				t.Errorf("%d reports, the last: %s", n, f.report)
			}
		})
	}
}
