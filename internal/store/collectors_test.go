package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestJoining(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	hour := noon.Add(time.Hour)
	if err := s.Invite(ctx, "monitor", "code-1", noon, hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join(ctx, "wrong", "key-1", noon); !errors.Is(err, ErrCode) {
		t.Errorf("a code nobody made: %v", err)
	}
	name, err := s.Join(ctx, "code-1", "key-1", noon.Add(time.Minute))
	if err != nil || name != "monitor" {
		t.Fatalf("got %q, %v", name, err)
	}
	if _, err := s.Join(ctx, "code-1", "key-2", noon.Add(2*time.Minute)); !errors.Is(err, ErrCode) {
		t.Errorf("a code used twice: %v", err)
	}
	if err := s.Invite(ctx, "monitor", "code-2", noon, hour); !errors.Is(err, ErrTaken) {
		t.Errorf("a name that's taken: %v", err)
	}
	c, err := s.Heard(ctx, "key-1", noon.Add(5*time.Minute))
	if err != nil || c.Name != "monitor" || !c.Seen.Equal(noon.Add(5*time.Minute)) {
		t.Errorf("heard: %+v, %v", c, err)
	}
	if _, err := s.Heard(ctx, "key-2", noon); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("a key nobody has: %v", err)
	}

	if err := s.Remove(ctx, "monitor", noon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Heard(ctx, "key-1", noon.Add(2*time.Hour)); !errors.Is(err, sql.ErrNoRows) || !s.Removed(ctx, "key-1") {
		t.Errorf("a removed collector's key still works: %v", err)
	}
	if err := s.Remove(ctx, "monitor", noon); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("removed twice: %v", err)
	}
	all, err := s.Collectors(ctx)
	if err != nil || len(all) != 1 || all[0].Removed.IsZero() {
		t.Errorf("its history should stay: %+v, %v", all, err)
	}
	// it can join again with a new code, as a new collector
	if err := s.Invite(ctx, "monitor", "code-3", noon.Add(2*time.Hour), noon.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join(ctx, "code-3", "key-3", noon.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Heard(ctx, "key-3", noon.Add(2*time.Hour)); err != nil || s.Removed(ctx, "key-3") {
		t.Errorf("after joining again: %v", err)
	}
}

func TestACodeRunsOut(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	if err := s.Invite(ctx, "web", "code", noon, noon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join(ctx, "code", "key", noon.Add(time.Hour)); !errors.Is(err, ErrCode) {
		t.Errorf("an hour later: %v", err)
	}
	// and removing a collector cancels a code for it that wasn't used
	if err := s.Invite(ctx, "db", "code-db", noon, noon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Invite(ctx, "web", "code-web", noon, noon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Join(ctx, "code-web", "key-web", noon); err != nil {
		t.Fatal(err)
	}
	if err := s.Invite(ctx, "web", "code-web-2", noon, noon.Add(time.Hour)); !errors.Is(err, ErrTaken) {
		t.Errorf("got %v", err)
	}
}
