package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

func TestTheScanner(t *testing.T) {
	s := &scanner{scan: func(_ context.Context, image, platform string) (collect.Image, error) {
		switch image {
		case "bad":
			return collect.Image{}, errors.New("no such image")
		case "killed":
			panic(http.ErrAbortHandler)
		}
		return collect.Image{OS: platform, Packages: []collect.Package{{Name: image}}}, nil
	}}
	srv := httptest.NewServer(s.handler())
	ask := askScanner(srv.URL, srv.Client())
	if img, err := ask(t.Context(), "nginx", "linux/arm64"); err != nil || img.OS != "linux/arm64" || img.Packages[0].Name != "nginx" {
		t.Errorf("%+v, %v", img, err)
	}
	if _, err := ask(t.Context(), "bad", ""); err == nil || err.Error() != "no such image" {
		t.Errorf("a failed scan: %v", err)
	}
	if _, err := ask(t.Context(), "killed", ""); err == nil || !strings.Contains(err.Error(), "more memory") || errors.Is(err, collect.ErrScannerDown) {
		t.Errorf("a scanner that died: %v", err)
	}
	if _, err := ask(t.Context(), "", ""); err == nil || !strings.Contains(err.Error(), "which image") {
		t.Errorf("no image: %v", err)
	}
	slow := *srv.Client()
	slow.Timeout = time.Nanosecond
	if _, err := askScanner(srv.URL, &slow)(t.Context(), "nginx", ""); err == nil || !strings.Contains(err.Error(), "took longer") {
		t.Errorf("a slow one: %v", err)
	}
	srv.Close()
	var err error
	for range 200 { // a port that was only just closed can still answer for a moment
		if _, err = askScanner(srv.URL, &http.Client{})(t.Context(), "nginx", ""); errors.Is(err, collect.ErrScannerDown) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("no scanner: %v", err)
}

// Whoever can reach the scanner can use its registry logins, so it stays inside the pod.
func TestTheScannerStaysInThePod(t *testing.T) {
	for at, ok := range map[string]bool{"127.0.0.1:8103": true, "[::1]:8103": true, "localhost:1": true, "0.0.0.0:8103": false, ":8103": false, "10.0.0.1:8103": false, "8103": false} {
		if err := loopback(at); (err == nil) != ok {
			t.Errorf("%s: %v", at, err)
		}
	}
	for at, ok := range map[string]bool{"http://127.0.0.1:8103": true, "http://localhost:8103/": true, "https://127.0.0.1:8103": false, "http://scanner:8103": false, "127.0.0.1:8103": false, "http://127.0.0.1:8103/x": false} {
		if err := scannerURL(at); (err == nil) != ok {
			t.Errorf("%s: %v", at, err)
		}
	}
}
