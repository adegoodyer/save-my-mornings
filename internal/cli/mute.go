package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

func newMute(app *App) *cobra.Command {
	var profile, until, lasting, reason string
	cmd := &cobra.Command{
		Use:   "mute <CVE|software> [system...]",
		Short: "Stop showing something you've dealt with, until it changes",
		Long: `Take something out of smm status and smm check because you've dealt with it for now, such as by
turning off the part with the fault. It covers what's open at the moment: a new CVE in the same
software is still shown, and so is the same one on another system.

It comes back by itself when there's a fix, when it gets worse or when the time is up, whichever
is first. Nothing is muted for longer than mute.longest, which is 90 days unless you change it.

To see what's muted: smm status --all`,
		Example: `  smm mute CVE-2031-1001 --reason "waiting for the new image"
  smm mute nginx laptop --for 14d
  smm mute nginx "web-server: shop"
  smm mute CVE-2031-1001 --until 2031-03-01`,
		Args: named("smm mute CVE-2031-1001"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if r, ok, err := loggedIn(profile); err != nil {
				return err
			} else if ok {
				var out struct{ Output string }
				if err := r.do(cmd.Context(), http.MethodPost, "/api/v1/mute", server.MuteRequest{Args: args, Until: until, For: lasting, Reason: reason}, &out); err != nil {
					return err
				}
				fmt.Fprint(app.Out, out.Output)
				return nil
			}
			p, st, err := open(profile)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			w := &page{out: app.Out, colour: app.Colour}
			return mute(cmd.Context(), st, w, app.now(), p.Lasting("mute.longest"), args, until, lasting, reason, inSettings(p))
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().StringVar(&until, "until", "", "the day it comes back, such as 2031-03-01")
	cmd.Flags().StringVar(&lasting, "for", "", "how long it's muted, such as 14d")
	cmd.Flags().StringVar(&reason, "reason", "", "why, to remind you")
	cmd.MarkFlagsMutuallyExclusive("until", "for")
	return cmd
}

func newUnmute(app *App) *cobra.Command {
	var profile string
	cmd := &cobra.Command{
		Use:   "unmute <CVE|software> [system...]",
		Short: "Show something again that was muted",
		Args:  named("smm unmute CVE-2031-1001"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if r, ok, err := loggedIn(profile); err != nil {
				return err
			} else if ok {
				var out struct{ Output string }
				if err := r.do(cmd.Context(), http.MethodPost, "/api/v1/unmute", map[string]any{"args": args}, &out); err != nil {
					return err
				}
				fmt.Fprint(app.Out, out.Output)
				return nil
			}
			p, st, err := open(profile)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			return unmute(cmd.Context(), st, &page{out: app.Out}, app.now(), args, inSettings(p))
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	return cmd
}

func named(example string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) == 0 {
			return errors.New("which CVE or software? For example: " + example)
		}
		return nil
	}
}

func spot(v store.Verdict) store.Spot { return store.Spot{CVE: v.CVE, System: v.System} }

// systems are the names that may follow the CVE or software, with what to call them in an error.
type systems struct {
	names []string
	where string // such as "a system in your settings file"
}

func inSettings(p config.Profile) systems {
	s := systems{where: "a system in your settings file. To see them: smm config list"}
	for _, sys := range p.Systems {
		s.names = append(s.names, sys.Name)
	}
	return s
}

// pick gives the open verdicts about a CVE or a piece of software, on the systems named or on
// all of them. A name is a whole system's or that of one part of it, such as a container, as smm
// status shows it.
func pick(ctx context.Context, st *store.Store, known systems, args []string) ([]store.Verdict, error) {
	now, err := st.Current(ctx)
	if err != nil {
		return nil, err
	}
	on := func(v store.Verdict, name string) bool {
		return v.Source == name || v.System == name || short([]string{v.System}) == name
	}
	for _, a := range args[1:] {
		if !slices.Contains(known.names, a) && !slices.ContainsFunc(now, func(v store.Verdict) bool { return on(v, a) }) {
			return nil, fmt.Errorf("%s isn't %s", a, known.where)
		}
	}
	return slices.DeleteFunc(now, func(v store.Verdict) bool {
		return !v.Open() || !strings.EqualFold(v.CVE, args[0]) && !strings.EqualFold(v.Software, args[0]) ||
			len(args) > 1 && !slices.ContainsFunc(args[1:], func(a string) bool { return on(v, a) })
	}), nil
}

// mute is smm mute, here or on a server.
func mute(ctx context.Context, st *store.Store, w *page, now time.Time, longest time.Duration, args []string, until, lasting, reason string, known systems) error {
	end, err := muteUntil(now, until, lasting, longest)
	if err != nil {
		return err
	}
	chosen, err := pick(ctx, st, known, args)
	if err != nil {
		return err
	}
	if len(chosen) == 0 {
		return fmt.Errorf("nothing that's open matches %s. To see what is: smm status --all", strings.Join(args, " on "))
	}
	if err := st.Mute(ctx, chosen, end, strings.TrimSpace(reason), now); err != nil {
		return err
	}
	mutes, err := st.Mutes(ctx, now)
	if err != nil {
		return err
	}
	_, set := setAside(chosen, mutes)
	for _, i := range set {
		w.line("%s  %s on %s: %s", w.paint(green, "✓"), clean(i.Software), short(i.Systems), few(i.CVEs, 4))
	}
	unless := "a fix comes out or it gets worse"
	if !slices.ContainsFunc(chosen, func(v store.Verdict) bool { return v.Fix == "" }) {
		unless = "it gets worse. There's already a fix" // so that can't be what it waits for
	}
	w.line("Muted until %s, unless %s", day(end), unless)
	return nil
}

// unmute is smm unmute, here or on a server.
func unmute(ctx context.Context, st *store.Store, w *page, now time.Time, args []string, known systems) error {
	chosen, err := pick(ctx, st, known, args)
	if err != nil {
		return err
	}
	mutes, err := st.Mutes(ctx, now)
	if err != nil {
		return err
	}
	var spots []store.Spot
	for _, v := range chosen {
		if s := spot(v); mutes[s].CVE != "" {
			spots = append(spots, s)
		}
	}
	if len(spots) == 0 {
		return fmt.Errorf("nothing that's muted matches %s. To see what is: smm status --all", strings.Join(args, " on "))
	}
	if err := st.Unmute(ctx, spots); err != nil {
		return err
	}
	w.line("It's shown again. To see it: smm status")
	return nil
}

func muteUntil(now time.Time, until, lasting string, longest time.Duration) (time.Time, error) {
	end := now.Add(longest)
	switch {
	case lasting != "":
		d, err := config.Duration(lasting)
		if err != nil {
			return end, fmt.Errorf("--for: %w", err)
		}
		end = now.Add(d)
	case until != "":
		d, err := time.ParseInLocation(time.DateOnly, until, now.Location())
		if err != nil {
			return end, fmt.Errorf("--until: %q isn't a date such as %s", until, now.AddDate(0, 1, 0).Format(time.DateOnly))
		}
		end = d
	}
	switch {
	case !end.After(now):
		return end, fmt.Errorf("--until: %s has already been", until)
	case end.After(now.Add(longest)):
		return end, fmt.Errorf("that's too long. The latest is %s, from mute.longest", day(now.Add(longest)))
	}
	return end, nil
}

func day(t time.Time) string { return t.Local().Format("2 January 2006") }

// Muted is one piece of software with what's muted in it.
type Muted struct {
	Software string    `json:"software"`
	CVEs     []string  `json:"cves"`
	Systems  []string  `json:"systems"`
	Until    time.Time `json:"until"`
	Reason   string    `json:"reason,omitempty"`
	verdicts []store.Verdict
}

// setAside takes out the verdicts that are muted.
func setAside(verdicts []store.Verdict, mutes map[store.Spot]store.Mute) (rest []store.Verdict, out []Muted) {
	type group struct {
		software, reason string
		until            time.Time
	}
	at := map[group]int{}
	for _, v := range verdicts {
		m, ok := mutes[spot(v)]
		if !ok || m.Ended != "" || !v.Open() {
			rest = append(rest, v)
			continue
		}
		g := group{v.Software, m.Reason, m.Until}
		i, ok := at[g]
		if !ok {
			i = len(out)
			at[g] = i
			out = append(out, Muted{Software: v.Software, Until: m.Until, Reason: m.Reason})
		}
		o := &out[i]
		if !slices.Contains(o.CVEs, v.CVE) {
			o.CVEs = append(o.CVEs, v.CVE)
		}
		if !slices.Contains(o.Systems, v.System) {
			o.Systems = append(o.Systems, v.System)
		}
		o.verdicts = append(o.verdicts, v)
	}
	slices.SortStableFunc(out, func(a, b Muted) int { return a.Until.Compare(b.Until) })
	return rest, out
}

func (m Muted) String() string {
	s := fmt.Sprintf("%s on %s until %s: %s", m.Software, short(m.Systems), day(m.Until), few(m.CVEs, 4))
	if m.Reason != "" {
		s += ". " + m.Reason
	}
	return s
}
