package investigate

import (
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOnlyPublicAddresses(t *testing.T) {
	for a, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "172.16.0.1": false, "169.254.169.254": false,
		"100.100.1.1": false, "0.0.0.0": false, "::1": false, "fd00::1": false, "fe80::1": false, "::ffff:10.0.0.1": false, "224.0.0.1": false,
		"64:ff9b::a00:1": false,
	} {
		if got := public(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: got %v", a, got)
		}
	}
	// by name and after the name is looked up
	w := NewWeb(t.TempDir(), 0)
	if _, err := w.Get(t.Context(), "https://localhost/"); err == nil || !strings.Contains(err.Error(), "isn't a public address") {
		t.Errorf("localhost: %v", err)
	}
}

func TestOnlyOrdinaryAddresses(t *testing.T) {
	for s, want := range map[string]bool{
		"https://example.com/a": true, "https://example.com:443/": true,
		"http://example.com/": false, "file:///etc/passwd": false, "https://user:pass@example.com/": false, "https://example.com:8443/": false, "https:///x": false,
	} {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := checkURL(u) == nil; got != want {
			t.Errorf("%s: got %v", s, got)
		}
	}
}

func TestDropUnfinishedKeepsCopies(t *testing.T) {
	w := NewWeb(t.TempDir(), 0)
	page := strings.Repeat("ab", 32)
	for _, name := range []string{page, page + ".etag"} {
		if err := os.WriteFile(filepath.Join(w.Dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// what a kill leaves behind: replace never gets to delete or rename its file
	err := replace(filepath.Join(w.Dir, page), func(io.Writer) error {
		if files, _ := os.ReadDir(w.Dir); len(files) != 3 {
			t.Errorf("while it's written: %v", files)
		}
		return w.DropUnfinished()
	})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the unfinished file was still there: %v", err)
	}
	if left, _ := os.ReadDir(w.Dir); len(left) != 2 || left[0].Name() != page || left[1].Name() != page+".etag" {
		t.Errorf("left %v", left)
	}
	if err := NewWeb(filepath.Join(t.TempDir(), "none"), 0).DropUnfinished(); err != nil {
		t.Errorf("before anything was fetched: %v", err)
	}
}

func TestTidyForgetsWhatNothingUses(t *testing.T) {
	w := NewWeb(t.TempDir(), 0)
	now := time.Now()
	for name, age := range map[string]time.Duration{"old": 31 * 24 * time.Hour, "new": 29 * 24 * time.Hour} {
		f := filepath.Join(w.Dir, name)
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Tidy(now); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(w.Dir); len(left) != 1 || left[0].Name() != "new" {
		t.Errorf("left %v", left)
	}
	if err := NewWeb(filepath.Join(t.TempDir(), "none"), 0).Tidy(now); err != nil {
		t.Errorf("before anything was fetched: %v", err)
	}
}
