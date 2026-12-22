package claude

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// releases serves a manifest and a build, which can be made to differ from it.
func releases(t *testing.T, build string, manifestSum string) (*httptest.Server, *int32) {
	t.Helper()
	var downloads int32
	sum := sha256.Sum256([]byte(build))
	if manifestSum == "" {
		manifestSum = hex.EncodeToString(sum[:])
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/2.1.355/manifest.json":
			fmt.Fprintf(w, `{"version":"2.1.355","platforms":{"linux-x64":{"checksum":%q,"size":%d}}}`, manifestSum, len(build))
		case "/2.1.355/linux-x64/claude":
			atomic.AddInt32(&downloads, 1)
			_, _ = w.Write([]byte(build))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &downloads
}

func TestInstall(t *testing.T) {
	srv, downloads := releases(t, "#!/bin/sh\necho claude\n", "")
	dir := t.TempDir()
	path, err := Install(t.Context(), srv.Client(), srv.URL, "2.1.355", "linux-x64", dir)
	if err != nil || path != filepath.Join(dir, "claude") {
		t.Fatalf("got %q, %v", path, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Errorf("not executable: %v, %v", info, err)
	}
	if _, err := Install(t.Context(), srv.Client(), srv.URL, "2.1.355", "linux-x64", dir); err != nil || *downloads != 1 {
		t.Errorf("a copy that matches was downloaded again: %d, %v", *downloads, err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Errorf("left behind: %v", files)
	}
}

// A build that isn't what the manifest says is never installed.
func TestInstallRefuses(t *testing.T) {
	srv, _ := releases(t, "something else", strings.Repeat("a", 64))
	for _, tt := range []struct{ name, version, platform, want string }{
		{"not a release", "latest", "linux-x64", "isn't a release"},
		{"a path in the version", "../../x", "linux-x64", "isn't a release"},
		{"no such build", "2.1.355", "plan9-x64", "has no build"},
		{"the wrong checksum", "2.1.355", "linux-x64", "doesn't match its manifest"},
		{"no such release", "9.9.9", "linux-x64", "404"},
	} {
		dir := t.TempDir()
		if _, err := Install(t.Context(), srv.Client(), srv.URL, tt.version, tt.platform, dir); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v", tt.name, err)
		}
		if files, _ := os.ReadDir(dir); len(files) != 0 {
			t.Errorf("%s: left %v", tt.name, files)
		}
	}
}
