package alert

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// Settings are what alerts.on, alerts.quiet_hours, alerts.wake_for and alerts.timezone say.
type Settings struct {
	On          []assess.Urgency // which urgencies are sent at all
	WakeUrgent  bool             // urgent ones are sent during quiet hours too
	Quiet       bool
	From, Until int // quiet hours, as minutes after midnight
	Location    *time.Location
}

// Entry is one open CVE on one system that isn't muted.
type Entry struct {
	store.Spot
	Title, Software, Reason, Advice string
	Fix                             string // the distribution's fixed version, once there is one
	Urgency                         assess.Urgency
}

// Alerter decides what to send and sends it. Run it after every check and every few minutes, so
// that the morning message goes when quiet hours end.
type Alerter struct {
	Store  *store.Store
	Sender Sender
	Settings
	Now     func() time.Time
	Log     *slog.Logger
	Version string
	// Problems gives what's wrong with smm itself. Nil when nothing tells.
	Problems func(ctx context.Context) ([]Problem, error)
}

const (
	started = "alerts.started"
	morning = "alerts.morning"  // when the last morning message was due
	closed  = "alerts.closed"   // how many that were sent have closed since then
	raised  = "alerts.problems" // the problems with smm itself that were sent, as JSON
)

// Run sends what's new or has changed: urgent ones at once, unless quiet hours hold them, and
// those marked soon in the morning message.
func (a *Alerter) Run(ctx context.Context) error {
	now := a.Now()
	open, err := Entries(ctx, a.Store, now)
	if err != nil {
		return err
	}
	sent, err := a.Store.Alerted(ctx)
	if err != nil {
		return err
	}
	if err := a.forgetClosed(ctx, open, sent); err != nil {
		return err
	}
	if began, err := a.Store.State(ctx, started); err != nil || began == "" {
		if err != nil {
			return err
		}
		return a.first(ctx, open, now)
	}

	var urgent, soon []Entry
	for _, e := range open {
		if !slices.Contains(a.On, e.Urgency) || !changed(e, sent) {
			continue
		}
		switch e.Urgency {
		case assess.Urgent:
			urgent = append(urgent, e)
		case assess.Soon:
			soon = append(soon, e)
		}
	}
	if len(urgent) > 0 && (!a.quiet(now) || a.WakeUrgent) {
		for _, group := range bySoftware(urgent) {
			if err := a.send(ctx, urgentMessage(group), group, now); err != nil {
				return err
			}
		}
	}
	waiting, err := a.problems(ctx, now)
	if err != nil {
		return err
	}
	return a.morning(ctx, soon, waiting, now)
}

// problems sends each problem with smm itself once when it starts and once when it stops. They
// wait during quiet hours, as none of them is worth waking anyone for. It gives those that wait
// for the morning message.
func (a *Alerter) problems(ctx context.Context, now time.Time) ([]Problem, error) {
	if a.Problems == nil {
		return nil, nil
	}
	open, err := a.Problems(ctx)
	if err != nil {
		return nil, err
	}
	sent, err := a.raisedBefore(ctx)
	if err != nil {
		return nil, err
	}
	quiet := a.quiet(now)
	still := map[string]bool{}
	var morning []Problem
	for _, p := range open {
		still[p.Key] = true
		if _, ok := sent[p.Key]; ok {
			continue
		}
		if p.Morning {
			morning = append(morning, p)
			continue
		}
		if quiet {
			continue
		}
		m := Message{Heading: "smm needs attention: " + p.Title, Command: "smm server status"}
		m.Items = []Item{{Alone: true, Fields: []Field{{"", p.What}, {"To fix it", p.Do}}}}
		if err := a.send(ctx, m, nil, now); err != nil {
			return nil, err
		}
		sent[p.Key] = p
	}
	for key, p := range sent {
		if still[key] {
			continue
		}
		if !p.Morning {
			if quiet {
				continue
			}
			if err := a.send(ctx, Message{Heading: "Resolved: " + p.Title, Command: "smm server status"}, nil, now); err != nil {
				return nil, err
			}
		}
		delete(sent, key)
	}
	return morning, a.raise(ctx, sent)
}

func (a *Alerter) raisedBefore(ctx context.Context) (map[string]Problem, error) {
	v, err := a.Store.State(ctx, raised)
	out := map[string]Problem{}
	if err != nil || v == "" {
		return out, err
	}
	err = json.Unmarshal([]byte(v), &out)
	return out, err
}

func (a *Alerter) raise(ctx context.Context, sent map[string]Problem) error {
	b, err := json.Marshal(sent)
	if err != nil {
		return err
	}
	return a.Store.SetState(ctx, raised, string(b))
}

// changed reports whether an entry hasn't been sent, has become more urgent or now has a fix.
func changed(e Entry, sent map[store.Spot]store.Alerted) bool {
	before, ok := sent[e.Spot]
	rank := func(u assess.Urgency) int {
		return slices.Index([]assess.Urgency{assess.Later, assess.Soon, assess.Urgent}, u)
	}
	return !ok || rank(e.Urgency) > rank(before.Urgency) || before.Fix == "" && e.Fix != ""
}

// forgetClosed drops what was sent about entries that have closed. It counts them for the
// morning message. One that opens again is then new.
func (a *Alerter) forgetClosed(ctx context.Context, open []Entry, sent map[store.Spot]store.Alerted) error {
	still := map[store.Spot]bool{}
	for _, e := range open {
		still[e.Spot] = true
	}
	var gone []store.Spot
	for p := range sent {
		if !still[p] {
			gone = append(gone, p)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	if err := a.Store.Forget(ctx, gone); err != nil {
		return err
	}
	n, _ := a.count(ctx)
	return a.Store.SetState(ctx, closed, strconv.Itoa(n+len(gone)))
}

func (a *Alerter) count(ctx context.Context) (int, error) {
	v, err := a.Store.State(ctx, closed)
	n, _ := strconv.Atoi(v)
	return n, err
}

// first sends one summary of what's open, rather than a message for everything at once.
func (a *Alerter) first(ctx context.Context, open []Entry, now time.Time) error {
	var on []Entry
	for _, e := range open {
		if slices.Contains(a.On, e.Urgency) {
			on = append(on, e)
		}
	}
	m := Message{Heading: "smm will send its alerts here", Command: "smm server status"}
	runs, err := a.Store.Runs(ctx, 1)
	if err != nil {
		return err
	}
	if len(on) == 0 {
		m.Lines = []string{"Nothing needs you at the moment. Urgent problems will come here as they're found. Anything that can wait a little comes in one message each morning."}
		if len(runs) > 0 && (runs[0].Error != "" || len(runs[0].Gaps) > 0) {
			m.Lines[0] = "Nothing was found so far, but the last check couldn't read everything it needs, so something may be missing. smm server status says what it couldn't read. Urgent problems will come here as they're found."
		}
	} else {
		m.Lines = []string{"These were already open when alerts were turned on. From now on, only new and changed ones are sent."}
		m.Items, m.Notes = summary(on)
		for i, g := range bySoftware(on)[:len(m.Items)] {
			m.Items[i].Urgency = string(g[0].Urgency) // these can be either
		}
	}
	if err := a.send(ctx, m, on, now); err != nil {
		return err
	}
	if err := a.Store.SetState(ctx, morning, stamp(now)); err != nil {
		return err
	}
	return a.Store.SetState(ctx, started, stamp(now))
}

// morning sends the day's message once quiet hours have ended, if there's anything to say.
func (a *Alerter) morning(ctx context.Context, soon []Entry, waiting []Problem, now time.Time) error {
	due := a.dueAt(now)
	last, err := a.Store.State(ctx, morning)
	if err != nil {
		return err
	}
	if now.Before(due) || a.quiet(now) || last != "" && !parse(last).Before(due) {
		return nil
	}
	gone, err := a.count(ctx)
	if err != nil {
		return err
	}
	if len(soon) > 0 || gone > 0 || len(waiting) > 0 {
		m := Message{Heading: fmt.Sprintf("%s to look at soon", plural(len(bySoftware(soon)), "piece of software", "pieces of software")), Command: "smm server status"}
		if len(soon) == 0 {
			m.Heading = "Nothing new needs you"
			if len(waiting) > 0 {
				m.Heading = "A note about smm itself"
			}
		}
		m.Items, m.Notes = summary(soon)
		for _, p := range waiting {
			m.Items = append(m.Items, Item{Title: "smm itself: " + p.Title, Fields: []Field{{"To fix it", p.Do}}})
		}
		if gone > 0 {
			verb := "have"
			if gone == 1 {
				verb = "has"
			}
			m.Notes = append(m.Notes, fmt.Sprintf("%s that you were told about %s been fixed or no longer apply.", plural(gone, "entry", "entries"), verb))
		}
		if err := a.send(ctx, m, soon, now); err != nil {
			return err
		}
		if len(waiting) > 0 {
			sent, err := a.raisedBefore(ctx)
			if err != nil {
				return err
			}
			for _, p := range waiting {
				sent[p.Key] = p
			}
			if err := a.raise(ctx, sent); err != nil {
				return err
			}
		}
	}
	if err := a.Store.SetState(ctx, closed, "0"); err != nil {
		return err
	}
	return a.Store.SetState(ctx, morning, stamp(due))
}

// dueAt is when today's morning message is due: when quiet hours end. Without them it's 07:00.
func (a *Alerter) dueAt(now time.Time) time.Time {
	t := now.In(a.loc())
	end := 7 * 60
	if a.Quiet {
		end = a.Until
	}
	return time.Date(t.Year(), t.Month(), t.Day(), end/60, end%60, 0, 0, a.loc())
}

func (a *Alerter) quiet(now time.Time) bool {
	if !a.Quiet {
		return false
	}
	t := now.In(a.loc())
	m := t.Hour()*60 + t.Minute()
	if a.From < a.Until {
		return m >= a.From && m < a.Until
	}
	return m >= a.From || m < a.Until // across midnight
}

func (a *Alerter) loc() *time.Location { return cmp.Or(a.Location, time.UTC) }

func (a *Alerter) send(ctx context.Context, m Message, about []Entry, now time.Time) error {
	if err := a.Sender.Send(ctx, m); err != nil {
		return fmt.Errorf("sending %q: %w", m.Heading, err)
	}
	if a.Log != nil {
		a.Log.Info("sent an alert", "heading", m.Heading, "entries", len(about))
	}
	remembered := make([]store.Alerted, 0, len(about))
	for _, e := range about {
		remembered = append(remembered, store.Alerted{Spot: e.Spot, Urgency: e.Urgency, Fix: e.Fix, Sent: now})
	}
	return a.Store.Alert(ctx, remembered)
}

// Test sends a message that says it's a test.
func (a *Alerter) Test(ctx context.Context) error {
	return a.Sender.Send(ctx, Message{
		Heading: "This is a test",
		Lines:   []string{fmt.Sprintf("It comes from smm server %s, which will send its alerts to this channel.", a.Version)},
		Command: "smm server status",
	})
}

// Entries gives what's open and not muted, with the short reason and the advice on fixing it.
func Entries(ctx context.Context, st *store.Store, now time.Time) ([]Entry, error) {
	current, err := st.Current(ctx)
	if err != nil {
		return nil, err
	}
	mutes, err := st.Mutes(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, v := range current {
		spot := store.Spot{CVE: v.CVE, System: v.System}
		if !v.Open() {
			continue
		}
		if _, muted := mutes[spot]; muted {
			continue
		}
		var d struct{ Reason, Fix string }
		_ = json.Unmarshal(v.Detail, &d)
		out = append(out, Entry{Spot: spot, Title: v.Title, Software: v.Software, Reason: d.Reason, Advice: d.Fix, Fix: v.Fix, Urgency: v.Urgency})
	}
	return out, nil
}

// bySoftware groups entries, as one upgrade fixes them all. The busiest comes first.
func bySoftware(es []Entry) [][]Entry {
	groups := map[string][]Entry{}
	var names []string
	for _, e := range es {
		if groups[e.Software] == nil {
			names = append(names, e.Software)
		}
		groups[e.Software] = append(groups[e.Software], e)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(groups[b]), len(groups[a])), strings.Compare(a, b))
	})
	out := make([][]Entry, 0, len(names))
	for _, n := range names {
		out = append(out, groups[n])
	}
	return out
}

func distinct(es []Entry, of func(Entry) string) []string {
	var out []string
	for _, e := range es {
		if v := of(e); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

func list(items []string, most int) string {
	if len(items) <= most {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:most], ", ") + fmt.Sprintf(" and %d more", len(items)-most)
}

// urgentMessage names the software and where it is in the heading, which is all that a phone shows,
// and doesn't say either again.
func urgentMessage(group []Entry) Message {
	systems := distinct(group, func(e Entry) string { return e.System })
	it := item(group, 5, 10)
	it.Title, it.Alone = "", true
	where := plural(len(systems), "system", "systems")
	if len(systems) == 1 {
		where, it.On = systems[0], ""
	}
	for i, c := range it.CVEs {
		at := slices.IndexFunc(group, func(e Entry) bool { return e.CVE == c.ID })
		it.CVEs[i].Title = brief(group[at].Title, 200)
	}
	it.Fields = []Field{{"Why", group[0].Reason}, {"Fix", advice(group)}}
	return Message{
		Heading: fmt.Sprintf("Urgent: %s on %s", cmp.Or(group[0].Software, "some software"), where),
		Items:   []Item{it},
		Command: "smm explain " + it.CVEs[0].ID,
	}
}

// item is one piece of software with its CVEs and the systems it's on.
func item(group []Entry, cves, systems int) Item {
	ids := distinct(group, func(e Entry) string { return e.CVE })
	on := distinct(group, func(e Entry) string { return e.System })
	it := Item{Title: cmp.Or(group[0].Software, "some software"), On: list(on, systems)}
	if len(ids) > cves {
		ids, it.More = ids[:cves], len(ids)-cves
	}
	for _, id := range ids {
		it.CVEs = append(it.CVEs, CVE{ID: id})
	}
	return it
}

func advice(group []Entry) string {
	if f := distinct(group, func(e Entry) string { return e.Advice }); len(f) > 0 {
		return f[0]
	}
	return ""
}

// summary is one short item for each piece of software, with a note if there are too many.
func summary(es []Entry) (items []Item, notes []string) {
	groups := bySoftware(es)
	for i, g := range groups {
		if i == 20 {
			return items, []string{fmt.Sprintf("There are %d more. smm server status shows them all.", len(groups)-20)}
		}
		it := item(g, 3, 5)
		it.Fields = []Field{{"Why", brief(g[0].Reason, 280)}, {"Fix", brief(advice(g), 280)}}
		items = append(items, it)
	}
	return items, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func parse(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}
