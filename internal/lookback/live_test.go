package main

import (
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

func answer(day int, system, os, version string) said {
	return said{cve: "CVE-2031-1", system: system, at: time.Date(2031, 1, day, 7, 0, 0, 0, time.UTC), verdict: assess.Affected,
		installed: triage.Installed{OS: os, Packages: []triage.Package{{Type: "deb", Name: "redis-server", Source: "redis", Version: version}}}}
}

func TestDistinct(t *testing.T) {
	got := distinct([]said{
		answer(3, "b", "debian 13.8", "5:8.0.2-3+deb13u1"), // the same software as the next, later
		answer(1, "a", "debian 13.7", "5:8.0.2-3+deb13u1"),
		answer(2, "a", "debian 13.7", "5:8.0.2-3+deb13u2"),
		{cve: "CVE-2031-1", system: "gone"}, // nothing was installed, so there's nothing to judge
	})
	if len(got) != 2 || got[0].system != "a" || got[0].at.Day() != 1 || got[1].at.Day() != 2 {
		t.Errorf("got %+v", got)
	}
}

// A verdict is judged by what was installed when it was given, not by what is now.
func TestRulingIsForThatTime(t *testing.T) {
	c := investigate.CaseFile{Fixes: []investigate.Fix{{Release: "debian 13", Package: "redis", Status: investigate.Fixed, Version: "5:8.0.2-3+deb13u2"}}}
	before, after := answer(1, "a", "debian 13.7", "5:8.0.2-3+deb13u1"), answer(2, "a", "debian 13.7", "5:8.0.2-3+deb13u2")
	if r := before.ruling(c); r != investigate.RuledAffected || score(r, assess.NotAffected) != "FALSE ALL-CLEAR" {
		t.Errorf("before the fix: %q", r)
	}
	if r := after.ruling(c); r != investigate.RuledFixed {
		t.Errorf("after it: %q", r)
	}
	mixed := before
	mixed.installed.Packages = append(mixed.installed.Packages, after.installed.Packages...)
	if r := mixed.ruling(c); r != investigate.NoRuling {
		t.Errorf("with both: %q", r)
	}
}
