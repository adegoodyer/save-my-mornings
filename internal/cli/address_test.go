package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestWhereAKeyMayBeSent(t *testing.T) {
	for at, ok := range map[string]bool{
		"https://smm.example.com": true, "http://localhost:8080": true, "http://127.0.0.1:8080": true,
		"http://smm.smm.svc:8080": true, "http://smm.smm.svc.cluster.local:8080": true,
		"http://smm.example.com": false, "http://smm.smm.svc.example.com": false, "http://smm": false, "http://svc": false, "http://192.0.2.1": false,
		"http://smm.smm.svc@example.com": false, "ftp://smm.smm.svc": false,
	} {
		if err := checkServer(at); (err == nil) != ok {
			t.Errorf("%s: %v", at, err)
		}
	}
}

// A key made through a port-forward is used with the address that the chart gives.
func TestAnotherAddressThanTheOneItJoined(t *testing.T) {
	file := filepath.Join(t.TempDir(), "collector.json")
	must(t, os.WriteFile(file, []byte(`{"server":"http://127.0.0.1:8080","name":"lab","key":"k"}`), 0o600))
	for set, want := range map[string]string{"": "http://127.0.0.1:8080", "http://smm.smm.svc:8080/": "http://smm.smm.svc:8080"} {
		t.Setenv("SMM_COLLECTOR_SERVER", set)
		if j, r, err := load(file, http.DefaultClient); err != nil || j.Server != want || r.server != want {
			t.Errorf("%q: %q, %q, %v", set, j.Server, r.server, err)
		}
	}
	t.Setenv("SMM_COLLECTOR_SERVER", "http://smm.example.com")
	if _, _, err := load(file, http.DefaultClient); err == nil {
		t.Error("it would send the key in the clear")
	}
}
