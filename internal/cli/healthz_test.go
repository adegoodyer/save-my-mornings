package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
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
