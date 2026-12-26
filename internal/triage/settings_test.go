package triage

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// collectors are machines that each answer for themselves. One with no answer is silent.
type collectors struct {
	systems
	mu     sync.Mutex
	listen map[string]string
	asked  []string
}

func (c *collectors) Setting(_ context.Context, s config.System, what collect.Setting) (assess.Fact, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, s.Name+" "+what.Program+" "+what.Name)
	if c.listen[s.Name] == "" {
		return assess.Fact{}, errors.New(s.Name + "'s collector didn't answer")
	}
	return assess.Fact{Kind: "setting", Text: "nginx's settings have: " + c.listen[s.Name]}, nil
}

// askingLab is a lab where nginx is only affected with quic on.
func askingLab(t *testing.T, listen map[string]string) (*lab, *collectors) {
	l := newLab(t)
	c := &collectors{systems: systems{}, listen: listen}
	for name := range listen {
		m := machine(t)
		m.Inventory = inventory(name, "debian 13", "1.26.3-3")
		c.systems[name] = []Found{{Inventory: m.Inventory, Machine: &m}}
	}
	l.feed.records = []cve.Record{about("CVE-2031-1001", "nginx", day24, "")}
	l.model.answer = func(in string) string {
		switch {
		case strings.Contains(in, "listen 443 quic"):
			return says("affected", "none", "", in)
		case strings.Contains(in, "listen 443 ssl"):
			return allClear("setting", in)
		}
		return says("not_sure", "setting", "nginx listen", in)
	}
	return l, c
}

func (l *lab) ask(c *collectors, at time.Time, settings *Settings, names ...string) Checked {
	l.t.Helper()
	g := NewGate(2)
	e := Engine{Sources: l.feed, Reader: c, Model: g.Through(l.model), Names: &shelf{}, Parallel: 2, Say: func(string, ...any) {}, Gate: g, Settings: settings}
	got, err := e.Check(l.t.Context(), l.st, pick(names...), Options{CatchUp: 7 * day24, DailyLimit: 100, KeepRuns: 90 * day24, Now: at})
	if err != nil {
		l.t.Fatal(err)
	}
	return got
}

func (l *lab) now() []store.Verdict {
	l.t.Helper()
	vs, err := l.st.Current(l.t.Context())
	if err != nil {
		l.t.Fatal(err)
	}
	return vs
}

// 2.7: an inconclusive verdict that a setting would settle is settled without help.
func TestACheckAsksForASetting(t *testing.T) {
	l, c := askingLab(t, map[string]string{"web": "listen 443 quic"})
	l.expect("on the server", l.ask(c, noon, &Settings{}, "web").Changed, "CVE-2031-1001 web affected")
	if got := strings.Join(c.asked, ", "); got != "web nginx listen" {
		t.Errorf("asked %q, want one question", got)
	}

	// smm check has somebody to ask, so it leaves the setting alone
	l, c = askingLab(t, map[string]string{"web": "listen 443 quic"})
	l.expect("on your own machine", l.ask(c, noon, nil, "web").Changed, "CVE-2031-1001 web not_sure")
	if len(c.asked) != 0 {
		t.Errorf("it read %q", c.asked)
	}
}

// Machines with the same packages share a verdict, but not their settings.
func TestASettingOnlySpeaksForItsOwnMachine(t *testing.T) {
	l, c := askingLab(t, map[string]string{"a": "listen 443 ssl", "b": "listen 443 quic", "c": "listen 443 ssl", "d": ""})
	c.systems["old"] = []Found{{Inventory: inventory("old", "debian 13", "1.22.1-9")}} // another version, with no machine to ask
	l.ask(c, noon, &Settings{}, "a", "b", "c", "d", "old")
	l.expect("each by its own setting", l.now(), "CVE-2031-1001 a not_affected", "CVE-2031-1001 b affected", "CVE-2031-1001 c not_affected", "CVE-2031-1001 d not_sure", "CVE-2031-1001 old not_sure")
	for _, v := range l.now() {
		if v.System == "d" && !strings.Contains(string(v.Detail), "d's collector didn't answer") {
			t.Errorf("it doesn't say why it isn't settled: %s", v.Detail)
		}
	}
}

// "Not affected, as it's off" is only true while it's off.
func TestAChangedSettingIsNoticed(t *testing.T) {
	l, c := askingLab(t, map[string]string{"web": "listen 443 ssl", "db": ""})
	l.ask(c, noon, &Settings{}, "web", "db")
	l.expect("at first", l.now(), "CVE-2031-1001 db not_sure", "CVE-2031-1001 web not_affected")

	calls, reads := len(l.model.asked), len(c.asked)
	l.ask(c, noon.Add(25*time.Hour), &Settings{}, "web", "db")
	if len(l.model.asked) != calls || len(c.asked) == reads {
		t.Errorf("with nothing changed it asked Claude %d questions and the collectors %d", len(l.model.asked)-calls, len(c.asked)-reads)
	}
	reads = len(c.asked)
	l.ask(c, noon.Add(26*time.Hour), &Settings{}, "web", "db")
	if len(c.asked) != reads {
		t.Error("the settings are read more than once a day")
	}

	c.listen = map[string]string{"web": "listen 443 quic", "db": "listen 443 ssl"}
	l.expect("news", l.ask(c, noon.Add(50*time.Hour), &Settings{}, "web", "db").Changed, "CVE-2031-1001 web affected")
	l.expect("a day later", l.now(), "CVE-2031-1001 db not_affected", "CVE-2031-1001 web affected")
	calls = len(l.model.asked)
	l.ask(c, noon.Add(75*time.Hour), &Settings{}, "web", "db")
	if len(l.model.asked) != calls {
		t.Error("what was read isn't kept, so it's judged again every day")
	}
}

// One from before the server could ask is settled the first time it can.
func TestAnOlderInconclusiveOneIsSettled(t *testing.T) {
	l, c := askingLab(t, map[string]string{"web": "listen 443 quic"})
	l.ask(c, noon, nil, "web")
	l.ask(c, noon.Add(time.Hour), &Settings{}, "web")
	l.expect("after the upgrade", l.now(), "CVE-2031-1001 web affected")
}

// smm explain asks before it reads. What it reads on one machine says nothing about its twin.
func TestLookReadsEverySystemItSpeaksFor(t *testing.T) {
	l, c := askingLab(t, map[string]string{"web1": "listen 443 ssl", "web2": "listen 443 quic"})
	e := engine(web{record: nginxRecord()}, nil, l.model)
	e.Reader = c
	r, err := e.Explain(t.Context(), id, pick("web1", "web2"))
	if err != nil || len(r.Verdicts) != 1 || len(c.asked) != 0 {
		t.Fatalf("they should share a verdict and nothing should be read yet: %+v, %q, %v", r.Verdicts, c.asked, err)
	}
	after, err := e.Look(t.Context(), r.Verdicts[0], r.Exploit)
	if err != nil {
		t.Fatal(err)
	}
	r.Replace(r.Verdicts[0], after...)
	got := map[string]assess.Verdict{}
	for _, v := range r.Verdicts {
		for _, s := range v.Systems {
			got[s] = v.Verdict
		}
	}
	if len(r.Verdicts) != 2 || got["web1"] != assess.NotAffected || got["web2"] != assess.Affected {
		t.Errorf("got %v", got)
	}
}

// A model that always wants one more setting doesn't go on for ever.
func TestAskingForSettingsEnds(t *testing.T) {
	l, c := askingLab(t, map[string]string{"web": "listen 443 quic"})
	n := 0
	l.model.answer = func(in string) string {
		n++
		return says("not_sure", "setting", "nginx x"+strings.Repeat("x", n), in)
	}
	l.ask(c, noon, &Settings{}, "web")
	l.expect("it stands", l.now(), "CVE-2031-1001 web not_sure")
	if len(c.asked) > 2*maxLooks {
		t.Errorf("it asked %d times", len(c.asked))
	}
}

// Nobody but a person can read a cluster's Secrets, so an answer comes from one and counts for a while.
func TestWhatSomebodySaidAboutACluster(t *testing.T) {
	const web, api = "shop: default/web, container nginx", "shop: default/api, container nginx"
	l, c := askingLab(t, nil)
	c.systems["shop"] = []Found{{Inventory: inventory(web, "debian 13", "1.26.3-3")}, {Inventory: inventory(api, "debian 13", "1.26.3-3")}}
	told, names := map[string]string{}, &shelf{}
	check := func(at time.Time) Checked {
		t.Helper()
		g := NewGate(2)
		e := Engine{Sources: l.feed, Reader: c, Model: g.Through(l.model), Names: names, Parallel: 2, Say: func(string, ...any) {}, Gate: g, Settings: &Settings{},
			Told: func(_ context.Context, f Found, what collect.Setting) (assess.Fact, bool) {
				s, ok := told[f.Name]
				return assess.Fact{Kind: "setting", Text: "nginx's settings have: " + s}, ok && what.Name == "listen"
			}}
		got, err := e.Check(t.Context(), l.st, pick("shop"), Options{CatchUp: 7 * day24, DailyLimit: 100, KeepRuns: 90 * day24, Now: at})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	ask := func() {
		if err := l.st.SetState(t.Context(), settingsRead, ""); err != nil {
			t.Fatal(err)
		}
	}
	check(noon)
	l.expect("nobody said anything", l.now(), "CVE-2031-1001 "+api+" not_sure", "CVE-2031-1001 "+web+" not_sure")

	// what's said about one says nothing about the other, though they have the same packages
	told[web] = "listen 443 ssl"
	ask()
	check(noon.Add(time.Hour))
	l.expect("one is off", l.now(), "CVE-2031-1001 "+api+" not_sure", "CVE-2031-1001 "+web+" not_affected")
	if n := check(noon.Add(2 * time.Hour)).Asked; n != 0 {
		t.Errorf("%d questions when nothing changed", n)
	}

	// it ends after a while. Nothing says that it's still off, so neither does smm
	delete(told, web)
	ask()
	check(noon.Add(3 * time.Hour))
	l.expect("it's too old", l.now(), "CVE-2031-1001 "+api+" not_sure", "CVE-2031-1001 "+web+" not_sure")
	if n := check(noon.Add(4 * time.Hour)).Asked; n != 0 {
		t.Errorf("%d questions after it ended", n)
	}
	told[web] = "listen 443 quic"
	ask()
	check(noon.Add(5 * time.Hour))
	l.expect("it was turned on", l.now(), "CVE-2031-1001 "+api+" not_sure", "CVE-2031-1001 "+web+" affected")
}
