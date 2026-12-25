package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/match"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// Settings lets an engine read a setting by itself when that would settle a verdict. It's for the
// server, where nobody is there to say yes. It keeps each answer, so that one run asks once.
type Settings struct {
	only string // the one check that somebody agreed to. Any when it's empty
	mu   sync.Mutex
	got  map[string]func() (assess.Fact, error)
}

func (s *Settings) read(ctx context.Context, r Reader, from config.System, what collect.Setting) (assess.Fact, error) {
	key := from.Name + "\n" + what.Program + " " + what.Name
	s.mu.Lock()
	if s.got == nil {
		s.got = map[string]func() (assess.Fact, error){}
	}
	ask := s.got[key]
	if ask == nil {
		ask = sync.OnceValues(func() (assess.Fact, error) { return r.Setting(ctx, from, what) })
		s.got[key] = ask
	}
	s.mu.Unlock()
	return ask()
}

// Read is a setting that a verdict asked for. It's kept so that a change to it is noticed.
type Read struct {
	Check string `json:"check"`           // as in Verdict.Check
	Found string `json:"found,omitempty"` // what the machine said
	Error string `json:"error,omitempty"` // or why it couldn't be read
}

func (g *group) hasRead(check string) bool {
	return slices.ContainsFunc(g.read, func(r Read) bool { return r.Check == check })
}

// setting reads one on a machine or gives what somebody said about a container's. It says no when
// there's nothing to ask.
func (e Engine) setting(ctx context.Context, f Found, what collect.Setting) (assess.Fact, bool, error) {
	switch {
	case f.Machine.HasSettings():
		fact, err := e.Settings.read(ctx, e.Reader, f.From, what)
		return fact, true, err
	case f.inCluster() && e.Told != nil:
		fact, ok := e.Told(ctx, f, what)
		return fact, ok, nil
	}
	return assess.Fact{}, false, nil
}

// settle reads the setting that a verdict is waiting for and assesses again with it. A verdict can
// cover several machines and each has settings of its own, so all of them are asked. Only those
// that gave the same answer still share a verdict.
func (e Engine) settle(ctx context.Context, v Verdict, exploit assess.Exploit, failed func(*group, error)) []Verdict {
	g := v.group
	what, ok := v.CanLook()
	if e.Settings == nil || !ok || len(g.read) >= maxLooks || e.Settings.only != "" && e.Settings.only != v.Check {
		return []Verdict{v}
	}
	facts, errs, asked := make([]assess.Fact, len(g.systems)), make([]error, len(g.systems)), make([]bool, len(g.systems))
	var wg sync.WaitGroup
	for i, s := range g.systems {
		wg.Go(func() { facts[i], asked[i], errs[i] = e.setting(ctx, s, what) })
	}
	wg.Wait()

	parts := map[Read]*group{}
	var order []Read
	for i, s := range g.systems {
		r := Read{Check: v.Check, Found: facts[i].Text}
		if !asked[i] {
			r = Read{}
		} else if errs[i] != nil {
			r = Read{Check: v.Check, Error: errs[i].Error()}
		}
		p := parts[r]
		if p == nil {
			p = &group{hits: g.hits, project: g.project, reach: -1, checked: map[string]bool{}, read: g.read}
			if r != (Read{}) {
				p.read = append(slices.Clone(g.read), r)
			}
			parts[r] = p
			order = append(order, r)
		}
		mine := g.facts[i]
		if r.Found != "" {
			mine = append(slices.Clone(mine), facts[i])
		}
		p.systems, p.facts = append(p.systems, s), append(p.facts, mine)
		if n := reach(mine); n > p.reach { // the one that's easiest to reach speaks for them all
			last := len(p.systems) - 1
			p.systems[0], p.systems[last] = p.systems[last], p.systems[0]
			p.facts[0], p.facts[last] = p.facts[last], p.facts[0]
			p.reach = n
		}
	}
	var out []Verdict
	for _, r := range order {
		p := parts[r]
		p.request = assess.Request{CVE: g.request.CVE, Documents: g.request.Documents, Facts: p.facts[0]}
		if r.Found != "" {
			out = append(out, e.assessGroup(ctx, p, exploit, failed)...)
			continue
		}
		same := v
		same.group, same.Systems, same.Read = p, names(p.systems), p.read
		if r.Error != "" {
			same.Reason = strings.TrimSpace(same.Reason + " " + r.Error)
		}
		out = append(out, same)
	}
	return out
}

// settingsRead is when the settings that verdicts rest on were last read again.
const settingsRead = "settings.read" // as in server.SettingsRead

// reread asks once a day for the settings that verdicts rest on. "Not affected, as it's off" is
// only true while it's off. A verdict is judged again when one has changed, when one can be read
// that couldn't be before or when nobody has asked for it yet. Without any of those it takes no
// questions to Claude.
func (k *checking) reread(ctx context.Context, already map[string]bool) []candidate {
	if k.Settings == nil {
		return nil
	}
	last, err := k.st.State(ctx, settingsRead)
	if err != nil {
		k.gap(err.Error())
		return nil
	}
	if at, err := time.Parse(time.RFC3339, last); err == nil && k.o.Now.Sub(at) < 24*time.Hour {
		return nil
	}
	at := map[string]int{}
	for i, f := range k.found {
		at[f.Name] = i
	}
	again := map[string][]int{}
	var mu sync.Mutex
	bySource := map[string][]store.Verdict{}
	for id, systems := range k.current {
		for _, v := range systems {
			if v.Verdict != Gone && !already[id] && !k.down[v.Source] {
				bySource[v.Source] = append(bySource[v.Source], v)
			}
		}
	}
	each(slices.Sorted(maps.Keys(bySource)), 8, func(source string) {
		for _, v := range bySource[source] {
			i, there := at[v.System]
			if !there || !k.found[i].Machine.HasSettings() && !k.found[i].inCluster() || !k.settingChanged(ctx, k.found[i], v) {
				continue
			}
			mu.Lock()
			again[v.CVE] = append(again[v.CVE], i)
			mu.Unlock()
		}
	})
	var out []candidate
	ids := slices.Sorted(maps.Keys(again))
	for _, id := range ids[:min(len(ids), refreshed)] {
		r, err := k.Sources.Record(ctx, id)
		if err != nil {
			k.gap(id + " couldn't be looked at again: " + err.Error())
			continue
		}
		c := candidate{record: r, hits: perSystem(len(k.found), k.about(r)), again: true}
		for _, i := range again[id] {
			if len(c.hits[i]) > 0 || match.IsKernel(r) && k.found[i].Kernel != nil {
				c.only = append(c.only, i)
			}
		}
		if len(c.only) > 0 {
			out = append(out, c)
		}
	}
	if len(ids) <= refreshed && ctx.Err() == nil { // else the next run carries on
		if err := k.st.SetState(ctx, settingsRead, k.o.Now.UTC().Format(time.RFC3339)); err != nil {
			k.gap(err.Error())
		}
	}
	return out
}

// settingChanged reports whether a verdict should be judged again for a setting.
func (k *checking) settingChanged(ctx context.Context, f Found, saved store.Verdict) bool {
	var v Verdict
	if json.Unmarshal(saved.Detail, &v) != nil {
		return false
	}
	reads := v.Read
	if name, ok := strings.CutPrefix(v.Check, "setting "); ok && len(reads) == 0 && saved.Open() {
		reads = []Read{{Check: "setting " + name}} // from before the check could ask
	}
	for _, r := range reads {
		what, err := collect.ParseSetting(strings.TrimPrefix(r.Check, "setting "))
		if err != nil {
			continue
		}
		fact, asked, err := k.setting(ctx, f, what)
		if !asked && r.Found != "" {
			return true // what somebody said about it doesn't count any more
		}
		if asked && err == nil && fact.Text != cmp.Or(r.Found, "\x00") {
			return true
		}
	}
	return false
}
