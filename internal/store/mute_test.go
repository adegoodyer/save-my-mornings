package store

import (
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// A mute that outlasts what it was for hides a hole, so each thing that should end one has a case.
func TestWhatEndsAMute(t *testing.T) {
	day := 24 * time.Hour
	was := func() (CVE, Verdict) {
		v := verdict("web", assess.NotSure, "nginx 1")
		return CVE{ID: "CVE-2031-1001", Title: "x", Published: "2031-01-09", Exploit: assess.Claimed, Record: "a"}, v
	}
	for _, tt := range []struct {
		name   string
		change func(*CVE, *Verdict)
		after  time.Duration
		want   string // part of why, or empty if it holds
	}{
		{"nothing changed", func(*CVE, *Verdict) {}, day, ""},
		{"another version that's affected too", func(_ *CVE, v *Verdict) { v.Packages = "nginx 1.1" }, day, ""},
		{"less urgent", func(_ *CVE, v *Verdict) { v.Urgency = assess.Later }, day, ""},
		{"an exploit that turned out not to be one", func(c *CVE, _ *Verdict) { c.Exploit = assess.NoneKnown }, day, ""},
		{"the last day", func(*CVE, *Verdict) {}, 30*day - time.Minute, ""},
		{"the time is up", func(*CVE, *Verdict) {}, 30 * day, "the time you set is up"},
		{"a fix", func(_ *CVE, v *Verdict) { v.Fix = "1.2-3" }, day, "there's a fix now, 1.2-3"},
		{"an exploit", func(c *CVE, _ *Verdict) { c.Exploit = assess.Confirmed }, day, "an exploit is now confirmed"},
		{"it's sure now", func(_ *CVE, v *Verdict) { v.Verdict = assess.Affected }, day, "now known to affect this"},
		{"more urgent", func(_ *CVE, v *Verdict) { v.Urgency = assess.Urgent }, day, "from soon to urgent"},
		{"the record changed", func(c *CVE, _ *Verdict) { c.Record = "b" }, day, "record changed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := open(t)
			ctx := t.Context()
			save := func(c CVE, v Verdict, at time.Time) {
				t.Helper()
				if _, err := s.Save(ctx, c, []Verdict{v}, at); err != nil {
					t.Fatal(err)
				}
			}
			c, v := was()
			save(c, v, noon)
			v.CVE = c.ID
			if err := s.Mute(ctx, []Verdict{v}, noon.Add(30*day), "why", noon); err != nil {
				t.Fatal(err)
			}
			c, v = was()
			tt.change(&c, &v)
			save(c, v, noon.Add(time.Hour))
			at := noon.Add(tt.after)
			spot := Spot{"CVE-2031-1001", "web"}
			mutes, err := s.Mutes(ctx, at)
			if err != nil || mutes[spot].Reason != "why" {
				t.Fatalf("got %+v, %v", mutes, err)
			}
			if got := mutes[spot].Ended; tt.want == "" && got != "" || !strings.Contains(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			ended, err := s.EndMutes(ctx, at)
			if err != nil || ended[spot] != (tt.want != "") {
				t.Errorf("ended %v, %v", ended, err)
			}
			if tt.want == "" {
				return
			}
			// once it's over it stays over, even when things go back to how they were, and it's only news once
			c, v = was()
			save(c, v, at)
			if again, err := s.EndMutes(ctx, at); err != nil || len(again) != 0 {
				t.Errorf("it's news again: %v, %v", again, err)
			}
			if mutes, _ := s.Mutes(ctx, noon); !strings.Contains(mutes[spot].Ended, tt.want) {
				t.Errorf("it's muted again: %+v", mutes)
			}
		})
	}
}

func TestAFixThatWasThereAlready(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	c := CVE{ID: "CVE-2031-1001", Title: "x", Published: "2031-01-09", Record: "a"}
	v := verdict("web", assess.Affected, "nginx 1")
	v.Fix = "1.2-3"
	see := func(want string) {
		t.Helper()
		if _, err := s.Save(ctx, c, []Verdict{v}, noon); err != nil {
			t.Fatal(err)
		}
		mutes, err := s.Mutes(ctx, noon)
		if got := mutes[Spot{c.ID, "web"}].Ended; err != nil || got != want {
			t.Errorf("got %q, %v, want %q", got, err, want)
		}
	}
	see("")
	v.CVE = c.ID
	if err := s.Mute(ctx, []Verdict{v}, noon.Add(time.Hour), "", noon); err != nil {
		t.Fatal(err)
	}
	see("")
	c.Record = "b" // the distribution is the one to ask, so a new record says nothing
	see("")
	v.Fix = "1.2-4"
	see("there's a fix now, 1.2-4")
}

// Somebody who muted one fault hasn't agreed to miss it when it comes back.
func TestAMuteGoesWithItsVerdict(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	c := CVE{ID: "CVE-2031-1001", Title: "x", Published: "2031-01-09"}
	for i, v := range []Verdict{verdict("web", assess.Affected, "nginx 1"), verdict("web", assess.NotAffected, "nginx 2"), verdict("web", assess.Affected, "nginx 1")} {
		if _, err := s.Save(ctx, c, []Verdict{v}, noon.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			v.CVE = c.ID
			if err := s.Mute(ctx, []Verdict{v}, noon.Add(99*time.Hour), "", noon); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.EndMutes(ctx, noon); err != nil {
			t.Fatal(err)
		}
		if mutes, err := s.Mutes(ctx, noon); err != nil || len(mutes) != 1-min(i, 1) {
			t.Errorf("%d: %+v, %v", i, mutes, err)
		}
	}
}
