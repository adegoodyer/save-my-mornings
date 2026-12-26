package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

func newExplain(app *App) *cobra.Command {
	var profile string
	var asJSON, evidence bool
	cmd := &cobra.Command{
		Use:   "explain <CVE> [system...]",
		Short: "Check one CVE in detail",
		Long: `Check whether one CVE or GitHub advisory affects your systems. Run it again after a fix.

Without a system it checks all of those in your settings file. A system is one of their
names or:
  local             this machine
  ssh:<host>        a Linux machine, by its name in your SSH config
  k8s:<context>     a cluster, by its context in your kubeconfig
  ./folder          a repository
  registry/app:1.2  a container image

With a server, a system is one that reports to it or one container in a cluster by its full name.

It only reads. If the answer is inconclusive, it may offer to read one more setting. In a cluster,
that's from the ConfigMaps and Secrets that hold it, with your own access. It shows you what it
found before it's sent.

Exit codes: 0 nothing needs you, 1 something does, 2 it couldn't be checked everywhere.`,
		Example: `  smm explain CVE-2021-44228
  smm explain CVE-2024-6387 local ssh:web1
  smm explain GHSA-jfh8-c2jp-5v3q k8s:homelab --evidence`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("which CVE? Such as: smm explain CVE-2021-44228")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if r, ok, err := loggedIn(profile); err != nil {
				return err
			} else if ok {
				r.client = &http.Client{Timeout: 20 * time.Minute} // a case file with a web search, then every machine
				fmt.Fprintf(app.Err, "· asking %s, which can take a few minutes\n", r.server)
				var rep triage.Report
				if err := r.do(ctx, http.MethodPost, "/api/v1/explain", map[string]any{"cve": args[0], "systems": args[1:]}, &rep); err != nil {
					return err
				}
				w := &page{out: app.Out, colour: app.Colour && !asJSON, evidence: evidence}
				if asJSON {
					if err := w.json(rep); err != nil {
						return err
					}
				} else {
					w.report(rep)
					if app.Ask {
						if err := offerFromServer(cmd, app, r, profile, &rep, w); err != nil {
							return err
						}
					}
				}
				return outcome(rep)
			}
			path, err := config.Path()
			if err != nil {
				return err
			}
			p, err := config.Load(path, profile)
			if err != nil {
				return err
			}
			systems, err := p.Pick(args[1:])
			if err != nil {
				return err
			}
			if len(systems) == 0 {
				return fmt.Errorf("there's nothing to check. Name a system, such as: smm explain %s local\nOr list yours in %s", args[0], path)
			}
			engine, err := app.Engine(p, func(format string, a ...any) { fmt.Fprintf(app.Err, "· "+format+"\n", a...) })
			if err != nil {
				return err
			}
			r, err := engine.Explain(ctx, args[0], systems)
			if err != nil {
				return err
			}
			w := &page{out: app.Out, colour: app.Colour && !asJSON, evidence: evidence}
			if !asJSON {
				w.report(r)
				if app.Ask {
					if err := offer(cmd, app, engine, systems, &r, w); err != nil {
						return err
					}
				}
			} else if err := w.json(r); err != nil {
				return err
			}
			return outcome(r)
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print everything as JSON")
	cmd.Flags().BoolVarP(&evidence, "evidence", "e", false, "show what each verdict rests on")
	return cmd
}

// exit is how a command ends with a code and no message.
type exit int

func (e exit) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// outcome is the exit code. "Nothing needs you" is only said when everything was checked.
func outcome(r triage.Report) error {
	switch {
	case slices.ContainsFunc(r.Verdicts, triage.Verdict.NeedsYou):
		return exit(ExitAction)
	case len(r.Unseen) > 0:
		return exit(ExitError)
	}
	return nil
}

// offer asks before reading anything that wasn't already.
func offer(cmd *cobra.Command, app *App, engine triage.Engine, systems []config.System, r *triage.Report, w *page) error {
	a := asking{app, bufio.NewReader(app.In)}
	told := map[string]collect.Found{}
	engine.Told = func(_ context.Context, f triage.Found, what collect.Setting) (assess.Fact, bool) {
		got, ok := told[what.Program+" "+what.Name+"\n"+f.Name]
		return got.Fact, ok
	}
	for _, v := range slices.Clone(r.Verdicts) {
		if v.NeedsImage() {
			image, ok := a.ask("Which image is built from %s? smm can look inside it. [name:tag or Enter to skip] ", clean(v.Systems[0]))
			if !ok {
				return nil
			}
			if image == "" {
				continue
			}
			after, err := engine.Explain(cmd.Context(), r.CVE, []config.System{{Name: image, Image: image}})
			if err != nil {
				return err
			}
			r.Swap(v, after)
			fmt.Fprintln(app.Out)
			w.systems(after)
			continue
		}
		for waiting := []triage.Verdict{v}; len(waiting) > 0; {
			v := waiting[0]
			waiting = waiting[1:]
			s, ok := v.CanLook()
			if !ok {
				continue
			}
			if _, containers := inClusters(v); len(containers) > 0 {
				found, there := a.readInClusters(cmd.Context(), s, containers, "Claude", func(cluster string) (string, bool) {
					i := slices.IndexFunc(systems, func(s config.System) bool { return s.Name == cluster })
					if i < 0 {
						return "", true
					}
					return systems[i].Cluster, true
				})
				if !there {
					return nil
				}
				for n, f := range found {
					told[s.Program+" "+s.Name+"\n"+n] = f
				}
				if len(found) == 0 {
					continue
				}
			} else if yes, there := a.yes("Check %s's %s setting on %s now? This only reads it.", clean(s.Program), clean(s.Name), clean(and(v.Systems))); !there {
				return nil
			} else if !yes {
				continue
			}
			after, err := engine.Look(cmd.Context(), v, r.Exploit)
			if err != nil {
				if cmd.Context().Err() != nil {
					return err
				}
				fmt.Fprintf(app.Err, "smm: %v\n", err)
				continue
			}
			r.Replace(v, after...)
			fmt.Fprintln(app.Out)
			for _, a := range after {
				w.verdict(a)
			}
			waiting = append(after, waiting...)
		}
	}
	return nil
}

// page writes a report for a person.
type page struct {
	out      io.Writer
	colour   bool
	evidence bool
}

const (
	red    = "31;1"
	yellow = "33;1"
	green  = "32;1"
	faint  = "2"
	bold   = "1"
)

func (p *page) paint(code, s string) string {
	if !p.colour {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p *page) line(format string, a ...any) { fmt.Fprintf(p.out, format+"\n", a...) }

func (p *page) json(r triage.Report) error {
	enc := json.NewEncoder(p.out)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

const namesShown = 4

func (p *page) report(r triage.Report) {
	p.line("%s", p.paint(bold, clean(r.CVE+": "+r.Title)))
	if r.Link != "" {
		p.line("%s", clean(r.Link))
	}
	about := "Published " + clean(r.Published) + ". "
	switch r.Exploit {
	case assess.NoneKnown:
		about += "No exploit known"
	default:
		about += "Exploit " + string(r.Exploit)
	}
	p.line("%s", about)
	if p.evidence {
		for _, s := range r.Signs {
			p.line("  %s", p.paint(faint, clean(s.Text+" ("+s.From+") "+s.URL)))
		}
	}
	p.line("")

	p.systems(r)
	p.line("")
	p.line("Checked %d of %d systems", r.Total-len(r.Unseen), r.Total)
	for _, g := range r.Gaps {
		p.line("%s", p.paint(faint, "Gap: "+clean(g)))
	}
}

func (p *page) systems(r triage.Report) {
	for _, v := range r.Verdicts {
		p.verdict(v)
	}
	switch n := len(r.NotInstalled); {
	case n > 0 && r.Kernel:
		p.line("%s  %d without a kernel of their own. Containers use their node's", p.paint(green, "✓"), n)
	case n > namesShown:
		p.line("%s  %s on the other %d", p.paint(green, "✓"), p.paint(green, "not installed"), n)
	case n > 0:
		p.line("%s  %s  %s", p.paint(green, "✓"), short(r.NotInstalled), p.paint(green, "not installed"))
	}
	// a cluster can have twenty with the same trouble
	var whys []string
	same := map[string][]string{}
	for _, u := range r.Unseen {
		why := anImage.ReplaceAllString(u.Why, "its image")
		if same[why] == nil {
			whys = append(whys, why)
		}
		same[why] = append(same[why], u.System)
	}
	for _, why := range whys {
		p.line("%s  %s  %s", p.paint(yellow, "!"), short(same[why]), p.paint(yellow, "not checked"))
		if len(same[why]) == 1 {
			for _, u := range r.Unseen {
				if u.System == same[why][0] {
					why = u.Why
				}
			}
		}
		p.wrapped("   ", why)
		if p.evidence && len(same[why]) > namesShown {
			p.wrapped("   Systems: ", strings.Join(same[why], ", "))
		}
	}
}

var anImage = regexp.MustCompile(`\bimage \S+`)

func (p *page) verdict(v triage.Verdict) {
	mark, colour, what := "?", yellow, "inconclusive"
	switch v.Verdict {
	case assess.Affected:
		mark, colour, what = "✗", red, "affected"
		if v.Urgency == assess.Urgent {
			what = "affected, urgent"
		}
	case assess.NotAffected:
		mark, colour, what = "✓", green, "not affected"
	case assess.Unrelated:
		mark, colour, what = "✓", green, "other software"
	case assess.NotSure:
		if v.Unlikely {
			what = "unlikely"
		}
	}
	p.line("%s  %s  %s", p.paint(colour, mark), short(v.Systems), p.paint(colour, what))
	p.wrapped("   ", v.Reason)
	if v.Verdict == assess.Affected && v.Fix != "" {
		p.wrapped("   "+p.paint(bold, "Fix: "), v.Fix)
	}
	if v.Verdict == assess.NotSure && v.Check != "" {
		p.wrapped("   To settle it: ", toSettle(v.Check))
	}
	if !p.evidence {
		return
	}
	if len(v.Systems) > namesShown {
		p.wrapped("   Systems: ", strings.Join(v.Systems, ", "))
	}
	for _, e := range v.Evidence {
		p.wrapped("   "+p.paint(faint, "· "+clean(e.From)+": "), "“"+e.Text+"”")
	}
}

func toSettle(check string) string {
	kind, name, _ := strings.Cut(check, " ")
	say := map[string]string{
		"package_version": "find out which version is installed", "setting": "look at the setting", "kernel_module": "see if this kernel module is loaded:",
		"process_running": "see if this is running:", "listening_port": "see who can reach port", "cpu_feature": "see if the processor has",
	}[kind]
	if kind == "package_version" {
		return say // the name is the software's, which is already there
	}
	return strings.TrimSpace(say + " " + name)
}

// short names a few systems and counts the rest. A cluster's name is only said once.
func short(systems []string) string {
	shown := systems
	if len(systems) > namesShown {
		shown = systems[:namesShown-1]
	}
	var out []string
	was := ""
	for _, s := range shown {
		cluster, rest, inCluster := strings.Cut(s, ": ")
		if !inCluster {
			rest = s
		}
		// shop/web, container web is just shop/web
		if m := aContainer.FindStringSubmatch(rest); m != nil {
			rest = m[1]
			if m[2] != m[3] {
				rest += " (" + m[3] + ")"
			}
		}
		if inCluster && cluster != was {
			rest = cluster + ": " + rest
			was = cluster
		}
		out = append(out, rest)
	}
	text := strings.Join(out, ", ")
	if n := len(systems) - len(shown); n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	return clean(text)
}

var aContainer = regexp.MustCompile(`^(\S+/([^/, ]+)), container (\S+)$`)

const columns = 100

func (p *page) wrapped(lead, text string) { p.wrappedTo("   ", lead, text) }

// wrappedTo lines up what follows the first line with an indent.
func (p *page) wrappedTo(indent, lead, text string) {
	line, used := lead, len(indent)
	for i, w := range strings.Fields(clean(text)) {
		if i > 0 && used+1+len(w) > columns {
			p.line("%s", line)
			line, used = indent, len(indent)
		} else if i > 0 {
			line += " "
		}
		line += w
		used += 1 + len(w)
	}
	p.line("%s", line)
}

// clean takes out what could control a terminal. Some of this text was written by strangers.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r): // also marks that reverse the text
			return -1
		}
		return r
	}, s)
}

// and lists names in a sentence: a, b and c.
func and(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
