package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

var noon = time.Date(2031, 1, 10, 12, 0, 0, 0, time.UTC)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "smm", "default")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func verdict(system string, v assess.Verdict, packages string) Verdict {
	return Verdict{System: system, Source: "lab", Verdict: v, Urgency: assess.Soon, Software: "nginx", Packages: packages, Detail: []byte(`{"reason":"x"}`)}
}

func TestOnlyChangesAreKept(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	c := CVE{ID: "CVE-2031-1001", Title: "x", Published: "2031-01-09", Exploit: assess.NoneKnown}
	save := func(at time.Time, v Verdict) int {
		t.Helper()
		changed, err := s.Save(ctx, c, []Verdict{v}, at)
		if err != nil {
			t.Fatal(err)
		}
		return len(changed)
	}
	if n := save(noon, verdict("web", assess.Affected, "nginx 1")); n != 1 {
		t.Errorf("the first: %d", n)
	}
	if n := save(noon.Add(time.Hour), verdict("web", assess.Affected, "nginx 1")); n != 0 {
		t.Errorf("the same again: %d", n)
	}
	if n := save(noon.Add(2*time.Hour), verdict("web", assess.NotAffected, "nginx 2")); n != 1 {
		t.Errorf("fixed: %d", n)
	}
	now, err := s.Current(ctx)
	if err != nil || len(now) != 1 || now[0].Verdict != assess.NotAffected || now[0].Title != "x" {
		t.Errorf("now: %+v, %v", now, err)
	}
	story, err := s.Story(ctx, "CVE-2031-1001")
	if err != nil || len(story) != 2 || !story[0].At.Equal(noon) || story[0].Verdict != assess.Affected {
		t.Errorf("story: %+v, %v", story, err)
	}
	if all, _ := s.CVEs(ctx); !all["CVE-2031-1001"].Found.Equal(noon) {
		t.Errorf("found: %v", all)
	}
}

func TestTheDayHasSoManyCalls(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	run, err := s.Start(ctx, noon, noon)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	for range 10 { // at once, as they are in a check
		wg.Go(func() {
			if s.Call(ctx, run, 4, noon.Add(time.Minute)) == nil {
				mu.Lock()
				passed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if passed != 4 {
		t.Errorf("%d calls got through a limit of 4", passed)
	}
	if err := s.Call(ctx, run, 4, noon.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "daily_limit") {
		t.Errorf("got %v", err)
	}
	if err := s.Call(ctx, run, 4, noon.Add(25*time.Hour)); err != nil {
		t.Errorf("the next day: %v", err)
	}
}

// It lists somebody's weak spots.
func TestAnOlderDatabaseIsUpgraded(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "smm.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(upgrades[0] + "\nPRAGMA user_version = 1; INSERT INTO dropped (cve, system, packages, at) VALUES ('CVE-2031-1', 'web', 'nginx 2', '2031-01-10T12:00:00.000Z');"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	d, err := s.Drops(context.Background())
	if err != nil || len(d) != 1 || d[0].Packages != "nginx 2" || !d[0].At.Equal(noon) || string(d[0].Detail) != "{}" {
		t.Errorf("got %+v, %v", d, err)
	}
}

func TestOnlyItsOwnerCanRead(t *testing.T) {
	_, dir := open(t)
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "smm.db"): 0o600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", path, info.Mode(), err)
		}
	}
}

func TestOpenedAgain(t *testing.T) {
	s, dir := open(t)
	if err := s.Checked(context.Background(), "web", Reach{noon, noon}); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := again.Reaches(context.Background()); err != nil || !r["web"].Until.Equal(noon) {
		t.Errorf("got %v, %v", r, err)
	}
	_ = again.Close()

	db, err := sql.Open("sqlite", filepath.Join(dir, "smm.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(upgrades)+1)); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "newer smm") {
		t.Errorf("with a newer one's database: %v", err)
	}
}
