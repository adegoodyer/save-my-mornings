package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// shape is how to print something.
type shape struct{ json, markdown, sarif bool }

func (s *shape) flags(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&s.json, "json", false, "print it as JSON")
	cmd.Flags().BoolVar(&s.markdown, "markdown", false, "print it as Markdown")
	cmd.Flags().BoolVar(&s.sarif, "sarif", false, "print it as SARIF, for code scanning")
	cmd.MarkFlagsMutuallyExclusive("json", "markdown", "sarif")
}

func open(profile string) (config.Profile, *store.Store, error) {
	path, err := config.Path()
	if err != nil {
		return config.Profile{}, nil, err
	}
	p, err := config.Load(path, profile)
	if err != nil {
		return p, nil, err
	}
	if len(p.Systems) == 0 {
		return p, nil, fmt.Errorf("there's nothing to check yet, as %s has no systems. To set it up: smm config init", path)
	}
	dir, err := store.Dir(p.Name)
	if err != nil {
		return p, nil, err
	}
	st, err := store.Open(dir)
	return p, st, err
}

func newCheck(app *App) *cobra.Command {
	var profile, since string
	var s shape
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Look for new vulnerabilities that affect you",
		Long: `Read every system in your settings file, find what's come out since last time and give a
verdict on whatever you run. It shows what's new. For everything that's open: smm status.

The first time it looks back two days (find.catch_up), or as far as you say with --since. After that it carries on from where it
was, so it doesn't matter if it misses a few days. Stopping it loses nothing either.

Exit codes: 0 nothing needs you, 1 something does, 2 something couldn't be checked.`,
		Example: `  smm check
  smm check --since 30d
  smm check -p work --markdown`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if r, ok, err := loggedIn(profile); err != nil {
				return err
			} else if ok {
				return fmt.Errorf("this profile is logged in to %s, which checks its collectors every hour. To see what it found: smm status. To check from this machine again: smm logout", r.server)
			}
			p, st, err := open(profile)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			o := triage.For(p, app.now())
			if since != "" {
				d, err := config.Duration(since)
				if err != nil {
					return fmt.Errorf("--since: %w", err)
				}
				o.Since = o.Now.Add(-d)
			}
			engine, err := app.Engine(p, func(format string, a ...any) { fmt.Fprintf(app.Err, "· "+format+"\n", a...) })
			if err != nil {
				return err
			}
			c, err := engine.Check(cmd.Context(), st, p.Systems, o)
			if err != nil {
				return err
			}
			changed, mutes, err := unmuted(cmd.Context(), st, c.Changed, app.now())
			if err != nil {
				return err
			}
			r := summary(c.Run, changed, c.Pending, mutes)
			r.New, r.Dropped, r.Asked, r.First = true, c.Dropped, c.Asked, c.First && since == ""
			if err := app.show(r, s, false); err != nil {
				return err
			}
			return r.outcome()
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().StringVar(&since, "since", "", "how far back to look, such as 30d")
	s.flags(cmd)
	return cmd
}

func newStatus(app *App) *cobra.Command {
	var profile string
	var all bool
	var s shape
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show what needs you",
		Long: `Show everything that's open from the checks so far. It doesn't look for anything new: that's
smm check.

Exit codes: 0 nothing needs you, 1 something does, 2 it isn't known, as something couldn't be
checked, the last check failed or it's over a day old.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return status(cmd.Context(), app, profile, s, all) },
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().BoolVarP(&all, "all", "a", false, "also show what can wait")
	s.flags(cmd)
	return cmd
}

func status(ctx context.Context, app *App, profile string, s shape, all bool) error {
	if r, ok, err := loggedIn(profile); err != nil {
		return err
	} else if ok {
		var sum Summary
		if err := r.do(ctx, http.MethodGet, "/api/v1/status", nil, &sum); err != nil {
			return err
		}
		if err := app.show(sum, s, all); err != nil {
			return err
		}
		if !s.json && !s.markdown && !s.sarif {
			showProblems(ctx, app, r)
		}
		return sum.outcome()
	}
	p, st, err := open(profile)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	r, err := Load(ctx, st, p.Lasting("fresh_for.checks"), app.now())
	if errors.Is(err, ErrNothingYet) {
		return fmt.Errorf("%w. Run: smm check", err)
	} else if err != nil {
		return err
	}
	if err := app.show(r, s, all); err != nil {
		return err
	}
	return r.outcome()
}

// ErrNothingYet means that no run has finished.
var ErrNothingYet = errors.New("nothing has been checked yet")

// Load gives what's open after the last run that worked, as smm status shows it, with why the last
// one failed if it did. fresh is how old the one that worked may be before it's out of date.
func Load(ctx context.Context, st *store.Store, fresh time.Duration, at time.Time) (Summary, error) {
	runs, err := st.Runs(ctx, 1)
	if err != nil {
		return Summary{}, err
	}
	if len(runs) == 0 {
		return Summary{}, ErrNothingYet
	}
	run, failed := runs[0], (*Failure)(nil)
	if run.Error != "" {
		failed = &Failure{At: run.Finished, Why: run.Error}
		whole, ok, err := st.Whole(ctx)
		if err != nil {
			return Summary{}, err
		}
		if !ok {
			return Summary{}, fmt.Errorf("%w, as the last try failed: %s", ErrNothingYet, clean(run.Error))
		}
		run = whole
	}
	now, err := st.Current(ctx)
	if err != nil {
		return Summary{}, err
	}
	pending, err := st.Pending(ctx)
	if err != nil {
		return Summary{}, err
	}
	mutes, err := st.Mutes(ctx, at)
	if err != nil {
		return Summary{}, err
	}
	r := summary(run, now, pending, mutes)
	r.Old, r.Asked, r.Failed = at.Sub(run.Finished) > fresh, run.Calls, failed
	return r, nil
}

// unmuted adds what came back because its mute ended to what changed.
func unmuted(ctx context.Context, st *store.Store, changed []store.Verdict, at time.Time) ([]store.Verdict, map[store.Spot]store.Mute, error) {
	ended, err := st.EndMutes(ctx, at)
	if err != nil {
		return nil, nil, err
	}
	if len(ended) > 0 {
		for _, v := range changed {
			delete(ended, spot(v))
		}
		now, err := st.Current(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, v := range now {
			if ended[spot(v)] {
				changed = append(changed, v)
			}
		}
	}
	mutes, err := st.Mutes(ctx, at)
	return changed, mutes, err
}

func newHistory(app *App) *cobra.Command {
	var profile string
	var asJSON, evidence bool
	cmd := &cobra.Command{
		Use:   "history [CVE]",
		Short: "Show what was found and how it ended",
		Example: `  smm history
  smm history CVE-2021-44228 --evidence`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if r, ok, err := loggedIn(profile); err != nil {
				return err
			} else if ok {
				q := url.Values{}
				if len(args) == 1 {
					q.Set("cve", cve.Tidy(args[0]))
				}
				if evidence {
					q.Set("evidence", "1")
				}
				if asJSON {
					q.Set("json", "1")
				}
				var out struct{ Output string }
				if err := r.do(cmd.Context(), http.MethodGet, "/api/v1/history?"+q.Encode(), nil, &out); err != nil {
					return err
				}
				fmt.Fprint(app.Out, out.Output)
				return nil
			}
			_, st, err := open(profile)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			w := &page{out: app.Out, colour: app.Colour && !asJSON, evidence: evidence}
			if len(args) == 1 {
				return w.story(cmd.Context(), st, cve.Tidy(args[0]), asJSON)
			}
			return w.history(cmd.Context(), st, asJSON)
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().BoolVarP(&evidence, "evidence", "e", false, "with a CVE, also show what the present verdicts rest on")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it as JSON")
	return cmd
}

// Item is one piece of software with everything that's open in it: one upgrade fixes it all.
type Item struct {
	Software string          `json:"software"`
	Verdict  assess.Verdict  `json:"verdict"`
	Urgency  assess.Urgency  `json:"urgency"`
	Systems  []string        `json:"systems"`
	CVEs     []string        `json:"cves"`
	Reason   string          `json:"reason"` // of the worst
	Fix      string          `json:"fix"`
	Back     []string        `json:"mute_ended,omitempty"` // why it's shown again
	Verdicts []store.Verdict `json:"verdicts"`
	passedOn bool            // the reason came from another system
}

// Summary is what status and check say.
type Summary struct {
	Checked   time.Time `json:"checked"`
	Since     time.Time `json:"since"`
	New       bool      `json:"only_what_changed"`
	First     bool      `json:"-"` // there was no check before this one
	Old       bool      `json:"out_of_date"`
	Failed    *Failure  `json:"last_check_failed,omitempty"` // then the rest is from the one before
	Open      []Item    `json:"open"`
	Muted     []Muted   `json:"muted,omitempty"`
	Closed    int       `json:"closed"`
	Systems   int       `json:"systems"`
	Unseen    []string  `json:"unseen"`
	Down      []string  `json:"down"` // whole systems from the settings file
	Pending   []string  `json:"not_assessed"`
	Why       string    `json:"not_assessed_because,omitempty"`
	Kernels   []string  `json:"kernels"`
	Gaps      []string  `json:"gaps"`
	Published int       `json:"published"`
	Dropped   int       `json:"taken_for_fixed"`
	Asked     int       `json:"questions_to_claude"` // by the check it shows
}

// Failure is a check that couldn't finish.
type Failure struct {
	At  time.Time `json:"at"`
	Why string    `json:"why"`
}

func detail(v store.Verdict) (d triage.Verdict) {
	_ = json.Unmarshal(v.Detail, &d)
	return d
}

var rank = map[assess.Urgency]int{assess.Urgent: 0, assess.Soon: 1, assess.Later: 2, assess.Fine: 3}

func summary(run store.Run, verdicts []store.Verdict, pending map[string]string, mutes map[store.Spot]store.Mute) Summary {
	s := Summary{Checked: run.Finished, Since: run.Since, Systems: run.Systems, Unseen: run.Unseen, Kernels: run.Kernels, Gaps: run.Gaps, Published: run.Published, Open: []Item{}}
	verdicts, s.Muted = setAside(verdicts, mutes)
	by := map[string]*Item{}
	var order []*Item
	for _, v := range verdicts {
		if !v.Open() {
			s.Closed++
			continue
		}
		k := v.Software
		if v.Urgency == assess.Later {
			k += " later" // what can wait isn't mixed with what can't
		}
		i := by[k]
		if i == nil {
			i = &Item{Software: v.Software, Verdict: v.Verdict, Urgency: v.Urgency}
			by[k] = i
			order = append(order, i)
		}
		d := detail(v)
		worse := rank[v.Urgency] < rank[i.Urgency]
		if worse {
			i.Urgency = v.Urgency
		}
		if i.Reason == "" || worse && v.Verdict == assess.Affected || v.Verdict == assess.Affected && i.Verdict != assess.Affected || i.passedOn && d.Like == "" && v.Verdict == i.Verdict {
			i.Verdict, i.Reason, i.Fix, i.passedOn = v.Verdict, d.Reason, d.Fix, d.Like != ""
		}
		if !slices.Contains(i.CVEs, v.CVE) {
			i.CVEs = append(i.CVEs, v.CVE)
		}
		if why := mutes[spot(v)].Ended; why != "" && !slices.Contains(i.Back, why) {
			i.Back = append(i.Back, why)
		}
		i.Verdicts = append(i.Verdicts, v)
	}
	for _, i := range order {
		// the ones that make it urgent are named first
		worst := slices.Clone(i.Verdicts)
		slices.SortStableFunc(worst, func(a, b store.Verdict) int {
			return cmp.Or(rank[a.Urgency]-rank[b.Urgency], strings.Compare(detail(a).Like, detail(b).Like))
		})
		for _, v := range worst {
			if !slices.Contains(i.Systems, v.System) {
				i.Systems = append(i.Systems, v.System)
			}
		}
		s.Open = append(s.Open, *i)
	}
	slices.SortStableFunc(s.Open, func(a, b Item) int {
		if d := rank[a.Urgency] - rank[b.Urgency]; d != 0 {
			return d
		}
		return len(b.CVEs) - len(a.CVEs)
	})
	for id, why := range pending {
		s.Pending, s.Why = append(s.Pending, id), why
	}
	slices.Sort(s.Pending)
	return s
}

func (s Summary) needsYou() []Item {
	return slices.DeleteFunc(slices.Clone(s.Open), func(i Item) bool { return i.Urgency != assess.Urgent && i.Urgency != assess.Soon })
}

func (s Summary) outcome() error {
	switch {
	case len(s.needsYou()) > 0:
		return exit(ExitAction)
	case len(s.Pending) > 0, s.Old, s.Failed != nil, slices.ContainsFunc(s.Unseen, func(u string) bool { return !strings.Contains(u, "no package list") }):
		return exit(ExitError)
	}
	return nil
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) show(s Summary, as shape, all bool) error {
	w := &page{out: a.Out, colour: a.Colour}
	switch {
	case as.json:
		enc := json.NewEncoder(a.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	case as.markdown:
		w.markdown(s)
	case as.sarif:
		return w.sarif(s, a.Version)
	default:
		w.summary(s, all, a.now())
	}
	return nil
}

func (p *page) summary(s Summary, all bool, now time.Time) {
	need, shown := s.needsYou(), s.needsYou()
	if all {
		shown = s.Open
	}
	switch {
	case len(need) == 0 && s.New:
		p.line("%s  %s", p.paint(green, "✓"), p.paint(bold, "Nothing new needs you"))
	case len(need) == 0:
		p.line("%s  %s", p.paint(green, "✓"), p.paint(bold, "Nothing needs you"))
	default:
		urgent := 0
		for _, i := range need {
			if i.Urgency == assess.Urgent {
				urgent++
			}
		}
		word := ""
		if s.New {
			word = "new: "
		}
		p.line("%s", p.paint(bold, fmt.Sprintf("%s%d urgent, %d soon", word, urgent, len(need)-urgent)))
	}
	p.line("")
	for _, i := range shown {
		p.item(i)
	}
	later := map[string]bool{}
	for _, i := range s.Open {
		if i.Urgency == assess.Later {
			for _, c := range i.CVEs {
				later[c] = true
			}
		}
	}
	if n := len(later); n > 0 && !all {
		p.line("%s  %d more can wait: smm status --all", p.paint(faint, "·"), n)
	}
	if len(s.Muted) > 0 && all {
		for _, m := range s.Muted {
			p.wrapped("·  ", "Muted: "+m.String())
		}
	} else if len(s.Muted) > 0 {
		quiet := map[string]bool{}
		for _, m := range s.Muted {
			for _, c := range m.CVEs {
				quiet[c] = true
			}
		}
		p.line("%s  %s", p.paint(faint, "·"), fmt.Sprintf("%d muted: smm status --all", len(quiet)))
	}
	for _, k := range s.Kernels {
		p.wrapped("·  ", k)
	}
	if n := len(s.Pending); n > 0 {
		p.line("%s  %s", p.paint(yellow, "!"), p.paint(yellow, fmt.Sprintf("%d may affect you but weren't assessed", n)))
		p.wrapped("   ", s.Why+": "+few(s.Pending, 6))
	}
	p.unseen(s.Unseen)
	for _, g := range s.Gaps {
		p.line("%s", p.paint(faint, "Gap: "+clean(g)))
	}
	p.line("")
	when := "Checked " + ago(now.Sub(s.Checked)) + ": "
	text := fmt.Sprintf("%s%d of %d systems", when, s.Systems-len(s.Unseen), s.Systems)
	if s.New {
		text = fmt.Sprintf("Checked %d of %d systems against %d CVEs since %s", s.Systems-len(s.Unseen), s.Systems, s.Published, s.Since.Local().Format("2 January"))
		if s.Dropped > 0 {
			text += fmt.Sprintf(". %d matched a version that's past the fix", s.Dropped)
		}
		if s.Asked == 1 {
			text += ". It asked Claude 1 question"
		} else if s.Asked > 1 {
			text += fmt.Sprintf(". It asked Claude %d questions", s.Asked)
		}
	}
	p.line("%s", text)
	if s.Failed != nil {
		p.line("%s", p.paint(yellow, "The last check failed "+ago(now.Sub(s.Failed.At))+", so this is from the one before:"))
		p.wrapped("   ", clean(s.Failed.Why))
		p.line("The next one that works also covers what this one missed")
	}
	if s.First {
		p.line("This was the first. To look further back: smm check --since 14d")
	}
	if s.Old {
		p.line("%s", p.paint(yellow, "That's out of date. Run: smm check"))
	}
}

func (p *page) item(i Item) {
	mark, colour, what := "?", yellow, "inconclusive"
	if i.Verdict == assess.Affected {
		mark, colour, what = "✗", red, "affected"
	}
	if i.Urgency == assess.Urgent {
		what += ", urgent"
	}
	p.line("%s  %s  %s", p.paint(colour, mark), p.paint(bold, clean(i.Software)), p.paint(colour, what))
	p.line("   %s", short(i.Systems))
	if len(i.CVEs) == 1 {
		p.wrapped("   ", i.CVEs[0]+": "+i.Verdicts[0].Title)
	} else {
		what := "CVEs"
		if slices.ContainsFunc(i.CVEs, cve.IsAdvisory) {
			what = "vulnerabilities"
		}
		p.wrapped("   ", fmt.Sprintf("%d %s: %s", len(i.CVEs), what, few(i.CVEs, 4)))
	}
	if len(i.Back) > 0 {
		p.wrapped("   ", "It was muted, but "+strings.Join(i.Back, " and "))
	}
	for _, e := range []assess.Exploit{assess.Confirmed, assess.Likely} {
		var with []string
		for _, v := range i.Verdicts {
			if v.Exploit == e && !slices.Contains(with, v.CVE) {
				with = append(with, v.CVE)
			}
		}
		if len(with) > 0 {
			p.wrapped("   "+p.paint(red, "Exploit "+string(e)+": "), few(with, 4))
		}
	}
	p.wrapped("   ", i.Reason)
	if i.Fix != "" {
		p.wrapped("   "+p.paint(bold, "Fix: "), i.Fix)
	}
	p.line("")
}

// unseen puts systems with the same trouble on one line.
func (p *page) unseen(all []string) {
	var whys []string
	same := map[string][]string{}
	for _, u := range all {
		i := strings.LastIndex(u, ": ")
		// the reason may have colons of its own, but a cluster's systems have one in front
		if parts := strings.SplitN(u, ": ", 3); len(parts) == 3 && strings.Contains(parts[1], ", container ") {
			i = len(parts[0]) + 2 + len(parts[1])
		} else if len(parts) > 1 {
			i = len(parts[0])
		}
		if i < 0 {
			continue
		}
		why := anImage.ReplaceAllString(strings.TrimPrefix(u[i:], ": "), "its image")
		if same[why] == nil {
			whys = append(whys, why)
		}
		same[why] = append(same[why], u[:i])
	}
	for _, why := range whys {
		p.line("%s  %s  %s", p.paint(yellow, "!"), short(same[why]), p.paint(yellow, "not checked"))
		p.wrapped("   ", why)
	}
}

func few(all []string, most int) string {
	if len(all) <= most {
		return strings.Join(all, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(all[:most-1], ", "), len(all)-most+1)
}

func ago(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return "just now"
	case d < 2*time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " minutes ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " hours ago"
	}
	return strconv.Itoa(int(d.Hours()/24)) + " days ago"
}

var special = strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", "*", `\*`, "_", `\_`, "`", "\\`", "[", `\[`, "]", `\]`)

// plain keeps text from outside from being Markdown.
func plain(s string) string { return special.Replace(clean(s)) }

func (p *page) markdown(s Summary) {
	p.line("# smm\n")
	p.line("Checked %s: %d of %d systems.\n", s.Checked.UTC().Format("2006-01-02 15:04 UTC"), s.Systems-len(s.Unseen), s.Systems)
	if s.Failed != nil {
		p.line("The last check failed on %s, so this is from the one before: %s\n", s.Failed.At.UTC().Format("2006-01-02 15:04 UTC"), plain(s.Failed.Why))
	}
	if len(s.Open) == 0 {
		p.line("Nothing is open.")
	} else {
		p.line("| Software | Verdict | Urgency | Systems | CVEs | Fix |\n| --- | --- | --- | --- | --- | --- |")
		for _, i := range s.Open {
			p.line("| %s | %s | %s | %s | %s | %s |", plain(i.Software), strings.ReplaceAll(string(i.Verdict), "_", " "), i.Urgency, plain(short(i.Systems)), plain(strings.Join(i.CVEs, ", ")), plain(i.Fix))
		}
	}
	var muted []string
	for _, m := range s.Muted {
		muted = append(muted, m.String())
	}
	for _, l := range []struct {
		name string
		all  []string
	}{{"Muted", muted}, {"Kernels", s.Kernels}, {"Not Assessed", s.Pending}, {"Not Checked", s.Unseen}, {"Gaps", s.Gaps}} {
		if len(l.all) > 0 {
			p.line("\n## %s\n", l.name)
			for _, x := range l.all {
				p.line("- %s", plain(x))
			}
		}
	}
}

type object = map[string]any

func (p *page) sarif(s Summary, version string) error {
	rules, results := []object{}, []object{}
	seen := map[string]bool{}
	add := func(v store.Verdict, u assess.Urgency, suppressed []object) {
		level := map[assess.Urgency]string{assess.Urgent: "error", assess.Soon: "warning"}[u]
		if level == "" {
			level = "note"
		}
		if !seen[v.CVE] {
			seen[v.CVE] = true
			rules = append(rules, object{"id": v.CVE, "shortDescription": object{"text": clean(v.CVE + ": " + v.Title)}, "helpUri": cmp.Or(detail(v).Link, "https://www.cve.org/CVERecord?id="+v.CVE)})
		}
		d := detail(v)
		r := object{"ruleId": v.CVE, "level": level, "message": object{"text": clean(strings.TrimSpace(v.System + ": " + d.Reason + " " + d.Fix))},
			"locations": []object{{"logicalLocations": []object{{"fullyQualifiedName": clean(v.System + "/" + v.Software), "kind": "module"}}}}}
		if suppressed != nil {
			r["suppressions"] = suppressed
		}
		results = append(results, r)
	}
	for _, i := range s.Open {
		for _, v := range i.Verdicts {
			add(v, i.Urgency, nil)
		}
	}
	for _, m := range s.Muted { // if they were left out they'd be taken for fixed
		for _, v := range m.verdicts {
			add(v, v.Urgency, []object{{"kind": "external", "justification": clean(strings.TrimSpace("muted until " + day(m.Until) + ". " + m.Reason))}})
		}
	}
	enc := json.NewEncoder(p.out)
	enc.SetIndent("", "  ")
	return enc.Encode(object{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []object{{
		"tool":    object{"driver": object{"name": "smm", "version": version, "informationUri": "https://github.com/adegoodyer/save-my-mornings", "rules": rules}},
		"results": results}}})
}

var words = map[assess.Verdict]string{assess.Affected: "affected", assess.NotAffected: "not affected", assess.NotSure: "inconclusive", assess.Unrelated: "other software", triage.Gone: "gone"}

func (p *page) history(ctx context.Context, st *store.Store, asJSON bool) error {
	all, err := st.CVEs(ctx)
	if err != nil {
		return err
	}
	now, err := st.Current(ctx)
	if err != nil {
		return err
	}
	type entry struct {
		CVE       string         `json:"cve"`
		Title     string         `json:"title"`
		Found     time.Time      `json:"found"`
		Published string         `json:"published"`
		Software  string         `json:"software"`
		Verdict   assess.Verdict `json:"verdict"` // the worst that still holds
		Systems   int            `json:"systems"`
	}
	worst := []assess.Verdict{triage.Gone, assess.Unrelated, assess.NotAffected, assess.NotSure, assess.Affected}
	by := map[string]*entry{}
	entries := []*entry{}
	for _, v := range now {
		e := by[v.CVE]
		if e == nil {
			e = &entry{CVE: v.CVE, Title: v.Title, Found: all[v.CVE].Found, Published: v.Published, Software: v.Software, Verdict: v.Verdict}
			by[v.CVE] = e
			entries = append(entries, e)
		}
		e.Systems++
		if slices.Index(worst, v.Verdict) > slices.Index(worst, e.Verdict) {
			e.Verdict = v.Verdict
		}
	}
	slices.SortStableFunc(entries, func(a, b *entry) int { return b.Found.Compare(a.Found) })
	if asJSON {
		enc := json.NewEncoder(p.out)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	if len(entries) == 0 {
		p.line("Nothing has been found yet")
		return nil
	}
	const most = 40
	for _, e := range entries[:min(len(entries), most)] {
		colour := map[assess.Verdict]string{assess.Affected: red, assess.NotSure: yellow}[e.Verdict]
		if colour == "" {
			colour = green
		}
		p.line("%s  %-16s %s  %s", e.Found.Local().Format("2 Jan"), e.CVE, p.paint(colour, fmt.Sprintf("%-14s", words[e.Verdict])), cut(clean(e.Software+": "+e.Title), 60))
	}
	if n := len(entries) - most; n > 0 {
		p.line("And %d older ones: smm history --json", n)
	}
	return nil
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func (p *page) story(ctx context.Context, st *store.Store, id string, asJSON bool) error {
	all, err := st.Story(ctx, id)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("%s hasn't come up. To check it now: smm explain %s", id, id)
	}
	if asJSON {
		enc := json.NewEncoder(p.out)
		enc.SetIndent("", "  ")
		return enc.Encode(all)
	}
	p.line("%s\n", p.paint(bold, clean(id+": "+all[0].Title)))
	if link := detail(all[len(all)-1]).Link; link != "" {
		p.line("%s\n", clean(link))
	}
	p.line("%-16s  published", clean(all[0].Published))
	// systems that got the same answer at the same time go together
	type moment struct {
		at, verdict, reason string
	}
	var order []moment
	systems := map[moment][]string{}
	now := map[string]store.Verdict{} // the last for each system
	for _, v := range all {
		m := moment{v.At.Local().Format("2006-01-02 15:04"), words[v.Verdict], detail(v).Reason}
		if systems[m] == nil {
			order = append(order, m)
		}
		systems[m] = append(systems[m], v.System)
		now[v.System] = v
	}
	for _, m := range order {
		p.line("%s  %s  %s", m.at, m.verdict, short(systems[m]))
		margin := strings.Repeat(" ", len(m.at)+2)
		p.wrappedTo(margin, margin, m.reason)
	}
	if p.evidence {
		p.restsOn(now)
	}
	return nil
}

// restsOn shows the evidence for the verdicts that hold now. Systems that got theirs from
// another have none of their own.
func (p *page) restsOn(now map[string]store.Verdict) {
	same := map[string][]string{}
	what := map[string]triage.Verdict{}
	for _, name := range slices.Sorted(maps.Keys(now)) {
		if d := detail(now[name]); len(d.Evidence) > 0 {
			k := now[name].At.String() + d.Reason
			same[k], what[k] = append(same[k], name), d
		}
	}
	for _, v := range now {
		if v.Exploit != "" {
			p.line("\nExploit: %s", v.Exploit)
			break
		}
	}
	p.line("\n%s", p.paint(bold, "What the present verdicts rest on"))
	if len(same) == 0 {
		p.line("Nothing is kept for these. For a new verdict with its evidence: smm explain")
	}
	for _, k := range slices.Sorted(maps.Keys(same)) {
		d := what[k]
		says := words[d.Verdict]
		if d.Unlikely && d.Verdict == assess.NotSure {
			says += ", but unlikely"
		}
		if when := map[assess.Urgency]string{assess.Urgent: "urgent", assess.Soon: "soon", assess.Later: "can wait"}[d.Urgency]; when != "" {
			says += ", " + when
		}
		p.line("%s  %s", short(same[k]), says)
		if d.Fix != "" {
			p.wrapped("   "+p.paint(bold, "Fix: "), d.Fix)
		}
		if d.Verdict == assess.NotSure && d.Check != "" {
			p.wrapped("   To settle it: ", toSettle(d.Check))
		}
		for _, e := range d.Evidence {
			p.wrapped("   "+p.paint(faint, "· "+clean(e.From)+": "), "“"+e.Text+"”")
		}
	}
}
