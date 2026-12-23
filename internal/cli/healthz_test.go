package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// helm test runs smm server healthz, as the image has nothing else to ask with.
func TestHealthz(t *testing.T) {
	healthy := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(`{"ok":true,"version":"1.2.3"}`))
	}))
	t.Cleanup(srv.Close)
	if code, out, errs := typed(t, noon, "server", "healthz", "--url", srv.URL+"/healthz"); code != ExitOK || !strings.Contains(out, "is healthy, version 1.2.3") {
		t.Errorf("healthy: exit %d, %s%s", code, out, errs)
	}
	healthy = false
	if code, _, errs := typed(t, noon, "server", "healthz", "--url", srv.URL+"/healthz"); code != ExitError || !strings.Contains(errs, "isn't healthy") {
		t.Errorf("unhealthy: exit %d, %s", code, errs)
	}
}

// Straight after an install the server may not answer yet: --wait keeps asking.
func TestHealthzWaits(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if asked < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"version":"1.2.3"}`))
	}))
	t.Cleanup(srv.Close)
	if code, out, errs := typed(t, noon, "server", "healthz", "--url", srv.URL, "--wait", "10s"); code != ExitOK || !strings.Contains(out, "is healthy") {
		t.Errorf("with --wait: exit %d, %s%s", code, out, errs)
	}
}
