package triage

import (
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/config"
)

// UAT 1.20: each setting reaches what it's for. The last case fails when a new one has no test.
func TestEverySettingIsUsed(t *testing.T) {
	login := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	set := map[string]string{"claude.config_dir": login, "claude.model": "opus", "claude.parallel": "3", "claude.timeout": "45s", "claude.daily_limit": "7",
		"find.catch_up": "5d", "fresh_for.sources": "3h", "fresh_for.checks": "50h", "mute.longest": "9d", "keep.runs": "12d", "keep.downloads": "11d",
		"server.trusted_proxies": "10.0.0.0/8", "alerts.on": "urgent", "alerts.quiet_hours": "23:00-06:00", "alerts.wake_for": "none", "alerts.timezone": "Europe/London",
		"collectors.silent_after": "6h", "heartbeat.url": "https://hc-ping.example.com/abc"}
	for k, v := range set {
		s, err := config.Find(k)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(s.Env(), v)
	}
	p, err := config.Load(t.TempDir()+"/none.yaml", "")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	code := func(m assess.Model) claude.Code { return m.(gated).model.(claude.Code) }
	assessor, web := code(e.Model), e.Sources.(public).Web
	o := For(p, noon)
	got := map[string]bool{
		"claude.config_dir":  assessor.ConfigDir == login && code(e.Searcher).ConfigDir == login,
		"claude.model":       assessor.Model == "opus",
		"claude.timeout":     assessor.Timeout == 45*time.Second,
		"claude.parallel":    e.Parallel == 3 && cap(e.Gate.slots) == 3,
		"claude.daily_limit": o.DailyLimit == 7,
		"find.catch_up":      o.CatchUp == 5*day24,
		"fresh_for.sources":  web.Fresh == 3*time.Hour,
		"keep.runs":          o.KeepRuns == 12*day24,
		"keep.downloads":     web.Keep == 11*day24,
		"fresh_for.checks":   p.Lasting("fresh_for.checks") == 50*time.Hour, // what it does: TestStatusWithNothingOpen
		"mute.longest":       p.Lasting("mute.longest") == 9*day24,          // what it does: TestMuteRefuses
		// what they do: TestTheAlerterFollowsTheSettings and the tests in internal/alert
		"alerts.on":          p.Get("alerts.on") == "urgent",
		"alerts.quiet_hours": p.Get("alerts.quiet_hours") == "23:00-06:00",
		"alerts.wake_for":    p.Get("alerts.wake_for") == "none",
		"alerts.timezone":    p.Get("alerts.timezone") == "Europe/London",
		// what they do: TestProblemsWithSmmItself and TestTheHeartbeat in internal/server
		"collectors.silent_after": p.Lasting("collectors.silent_after") == 6*time.Hour,
		"heartbeat.url":           p.Get("heartbeat.url") == "https://hc-ping.example.com/abc",
		"server.trusted_proxies": func() bool { // what it does: TestTheClientIsOnlyTakenFromTrustedProxies
			ps, err := config.Prefixes(p.Get("server.trusted_proxies"))
			return err == nil && len(ps) == 1 && ps[0].String() == "10.0.0.0/8"
		}(),
	}
	for _, s := range config.Settings {
		if !got[s.Key] {
			t.Errorf("%s has no effect or no test", s.Key)
		}
	}
}

// What they do once they're there. The day's limit has a test of its own.
func TestOptions(t *testing.T) {
	l := newLab(t)
	o := For(config.Profile{Values: values(t)}, noon)
	if o.CatchUp != 2*day24 {
		t.Fatalf("got %+v", o)
	}
	l.check(noon.Add(-100 * day24))
	l.check(noon)
	runs, err := l.st.Runs(t.Context(), 10)
	if err != nil || len(runs) != 1 || !runs[0].Started.Equal(noon) {
		t.Errorf("the one from 100 days ago should be gone: %+v, %v", runs, err)
	}
}

func values(t *testing.T) []config.Value {
	t.Helper()
	p, err := config.Load(t.TempDir()+"/none.yaml", "")
	if err != nil {
		t.Fatal(err)
	}
	return p.Values
}
