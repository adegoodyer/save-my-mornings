package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/doctor"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

const kinds = `  local             this machine
  ssh:<host>        a Linux machine, by its name in your SSH config
  k8s:<context>     a cluster, by its context in your kubeconfig
  ./folder          a repository
  registry/app:1.2  a container image`

func newConfig(app *App) *cobra.Command {
	var profile string
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show and change settings",
		Long: `Show and change settings, in ~/.config/smm/config.yaml. It can also be edited by hand: what
smm changes leaves the rest of it, with your comments, as it was.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.PersistentFlags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	file := func() (string, error) { return config.Path() }

	var asJSON bool
	list := &cobra.Command{
		Use:   "list",
		Short: "Show every setting and where it comes from",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			path, err := file()
			if err != nil {
				return err
			}
			p, err := config.Load(path, profile)
			if err != nil {
				return err
			}
			return listSettings(app, path, p, asJSON)
		},
	}
	list.Flags().BoolVar(&asJSON, "json", false, "print it as JSON")

	var defaults bool
	// where gives the profile to change: empty for the defaults
	where := func(path string) (string, error) {
		if defaults {
			return "", nil
		}
		p, err := config.Load(path, profile)
		return p.Name, err
	}
	set := &cobra.Command{
		Use:     "set <setting> <value>",
		Short:   "Change a setting",
		Example: "  smm config set claude.model opus\n  smm config set keep.runs 30d --defaults",
		Args:    cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			if args[1] == "" {
				return fmt.Errorf("to go back to the default: smm config unset %s", args[0])
			}
			path, err := file()
			if err != nil {
				return err
			}
			name, err := where(path)
			if err != nil {
				return err
			}
			return config.Set(path, name, args[0], args[1])
		},
	}
	unset := &cobra.Command{
		Use:   "unset <setting>",
		Short: "Go back to a setting's default",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			path, err := file()
			if err != nil {
				return err
			}
			name, err := where(path)
			if err != nil {
				return err
			}
			return config.Set(path, name, args[0], "")
		},
	}
	for _, c := range []*cobra.Command{set, unset} {
		c.Flags().BoolVar(&defaults, "defaults", false, "for every profile that doesn't set its own")
	}
	add := &cobra.Command{
		Use:   "add <name> <system>",
		Short: "Add a system to check",
		Long: `Add a system to check, with a name of your choice. With -p and a new name it makes that
profile. A system is one of:
` + kinds,
		Example: "  smm config add laptop local\n  smm config add web ssh:web1\n  smm config add shop registry.example.com/shop:latest -p work",
		Args:    cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			path, err := file()
			if err != nil {
				return err
			}
			s, err := systemFrom(args[0], args[1])
			if err != nil {
				return err
			}
			name := profile
			if name == "" {
				p, err := config.Load(path, "")
				if err != nil {
					return err
				}
				name = p.Name
			}
			return config.Add(path, name, s)
		},
	}
	remove := &cobra.Command{
		Use:   "remove <name>",
		Short: "Stop checking a system",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			path, err := file()
			if err != nil {
				return err
			}
			p, err := config.Load(path, profile)
			if err != nil {
				return err
			}
			return config.Remove(path, p.Name, args[0])
		},
	}
	start := &cobra.Command{
		Use:   "init",
		Short: "Set smm up by answering a few questions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := file()
			if err != nil {
				return err
			}
			return setUp(cmd.Context(), app, path, profile)
		},
	}
	cmd.AddCommand(start, list, set, unset, add, remove)
	return cmd
}

// systemFrom reads what was typed, in the form that explain also takes.
func systemFrom(name, what string) (config.System, error) {
	s, err := config.Profile{}.Pick([]string{what})
	if err != nil {
		return config.System{}, err
	}
	s[0].Name = name
	if s[0].Repo != "" { // it has to mean the same from any folder
		if s[0].Repo, err = filepath.Abs(s[0].Repo); err != nil {
			return s[0], err
		}
		if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(s[0].Repo, home+"/") {
			s[0].Repo = "~" + strings.TrimPrefix(s[0].Repo, home)
		}
	}
	return s[0], nil
}

func listSettings(app *App, path string, p config.Profile, asJSON bool) error {
	if asJSON {
		type value struct {
			Key   string `json:"key"`
			Value string `json:"value"`
			From  string `json:"from"`
			Env   string `json:"env"`
		}
		out := struct {
			File     string          `json:"file"`
			Profile  string          `json:"profile"`
			Systems  []config.System `json:"systems"`
			Settings []value         `json:"settings"`
		}{path, p.Name, p.Systems, nil}
		for _, v := range p.Values {
			out.Settings = append(out.Settings, value{v.Key, v.Value, v.From, v.Env()})
		}
		enc := json.NewEncoder(app.Out)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	w := &page{out: app.Out, colour: app.Colour}
	w.line("%s", w.paint(bold, clean("Profile "+p.Name+", from "+path)))
	w.line("")
	for _, s := range p.Systems {
		w.line("%-20s %s", clean(s.Name), clean(describe(s)))
	}
	if len(p.Systems) == 0 {
		w.line("No systems yet. Add one, such as: smm config add laptop local")
	}
	w.line("")
	for _, v := range p.Values {
		shown := v.Value
		if shown == "" {
			shown = "-"
		}
		from := v.From
		if from == "built in" {
			from = w.paint(faint, from)
		}
		w.line("%-20s %-12s %s", v.Key, clean(shown), from)
		w.line("%-20s %s", "", w.paint(faint, v.Help))
	}
	return nil
}

func describe(s config.System) string {
	switch {
	case s.Cluster != "":
		return "cluster " + s.Cluster
	case s.Machine == "local":
		return "this machine"
	case s.Machine != "":
		return "machine " + s.Machine
	case s.Repo != "":
		return "repo " + s.Repo
	}
	return "image " + s.Image
}

// setUp asks what to check and writes it. Nothing is written until the last question.
func setUp(ctx context.Context, app *App, path, profile string) error {
	if !app.Ask {
		return errors.New("init asks questions, so it needs a terminal. Without one: smm config add laptop local")
	}
	f, err := config.Read(path)
	if err != nil {
		return err
	}
	if profile == "" {
		profile = "personal"
	}
	if _, there := f.Profiles[profile]; there {
		return fmt.Errorf("%s already has a profile %s. To add to it: smm config add <name> <system>", path, profile)
	}
	in := bufio.NewReader(app.In)
	gone := errors.New("stopped, with nothing written")
	ask := func(format string, a ...any) (string, error) {
		fmt.Fprintf(app.Out, format, a...)
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(app.Out)
			return "", gone
		}
		return strings.TrimSpace(line), nil
	}
	yes := func(format string, a ...any) (bool, error) {
		s, err := ask(format+" [Y/n] ", a...)
		s = strings.ToLower(s)
		return s == "" || s == "y" || s == "yes", err
	}

	var systems []config.System
	add := func(name, what string) error {
		s, err := systemFrom(name, what)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(systems, func(o config.System) bool { return o.Name == s.Name }) {
			return fmt.Errorf("there's already one called %s", s.Name)
		}
		systems = append(systems, s)
		return nil
	}
	fmt.Fprint(app.Out, "smm only reads. It uses the logins you already have and stores none of them.\n\n")
	if ok, err := yes("Check this machine?"); err != nil {
		return err
	} else if ok {
		if err := add("this-machine", "local"); err != nil {
			return err
		}
	}
	if app.Outside.Run != nil {
		said, err := app.Outside.Run(ctx, nil, "kubectl", "config", "get-contexts", "--output=name")
		if contexts := strings.Fields(said); err == nil && len(contexts) > 0 {
			fmt.Fprintln(app.Out, "\nClusters in your kubeconfig:")
			for _, c := range contexts {
				// no is the usual answer: a kubeconfig often has work's clusters beside your own
				answer, err := ask("  %s? [y/N] ", clean(c))
				if err != nil {
					return err
				}
				if answer = strings.ToLower(answer); answer == "y" || answer == "yes" {
					if err := add(strings.ReplaceAll(c, ": ", "-"), "k8s:"+c); err != nil {
						return err
					}
				}
			}
		}
	}
	fmt.Fprintf(app.Out, "\nAnything else? One at a time or Enter to finish:\n%s\n", kinds)
	for {
		what, err := ask("> ")
		if err != nil {
			return err
		}
		if what == "" {
			break
		}
		name := strings.TrimPrefix(strings.TrimPrefix(what, "ssh:"), "k8s:")
		if len(name) > 1 && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "~")) {
			name = filepath.Base(name)
		}
		if err := add(name, config.Home(what)); err != nil {
			fmt.Fprintf(app.Out, "  %s\n", clean(err.Error()))
		}
	}
	if len(systems) == 0 {
		return errors.New("there's nothing to check, so nothing was written")
	}
	dir, err := ask("\nWhich Claude login? Enter for the usual one or its folder: ")
	if err != nil {
		return err
	}
	if dir != "" {
		if info, err := os.Stat(config.Home(dir)); err != nil || !info.IsDir() {
			return fmt.Errorf("there's no folder %s. Nothing was written", dir)
		}
	}

	fmt.Fprintf(app.Out, "\nProfile %s:\n", profile)
	for _, s := range systems {
		fmt.Fprintf(app.Out, "  %-20s %s\n", clean(s.Name), clean(describe(s)))
	}
	if ok, err := yes("Write it to %s?", path); err != nil {
		return err
	} else if !ok {
		return gone
	}
	if err := config.Add(path, profile, systems...); err != nil {
		return err
	}
	if dir != "" {
		if err := config.Set(path, profile, "claude.config_dir", dir); err != nil {
			return err
		}
	}
	fmt.Fprint(app.Out, "\nDone. Next:\n  smm doctor    # see that everything can be reached\n  smm check     # the first takes a few minutes\n")
	return nil
}

func newDoctor(app *App) *cobra.Command {
	var profile string
	var redact, asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Find out what's wrong with your setup",
		Long: `See that the settings, the Claude login and every system work, without checking anything for
vulnerabilities. It costs no Claude calls.

Exit codes: 0 all is well, 1 something needs fixing.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := config.Path()
			if err != nil {
				return err
			}
			p := doctor.Patient{File: path}
			p.Profile, p.Problem = config.Load(path, profile)
			if p.Problem == nil {
				p = lastCheck(cmd.Context(), p)
			}
			found := doctor.Examine(cmd.Context(), p, app.Outside)
			if redact {
				found = doctor.Redact(found, p.Profile)
			}
			return app.diagnosis(found, asJSON)
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().BoolVar(&redact, "redact", false, "hide names, hosts and folders, for a bug report")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it as JSON")
	return cmd
}

// lastCheck adds what the database says, without making one.
func lastCheck(ctx context.Context, p doctor.Patient) doctor.Patient {
	dir, err := store.Dir(p.Profile.Name)
	if err != nil {
		p.Store = err
		return p
	}
	p.Dir = dir
	if _, err := os.Stat(filepath.Join(dir, "smm.db")); err != nil {
		return p
	}
	st, err := store.Open(dir)
	if err != nil {
		p.Store = err
		return p
	}
	defer func() { _ = st.Close() }()
	runs, err := st.Runs(ctx, 1)
	if err == nil && len(runs) > 0 {
		p.Checked = runs[0].Finished
	}
	pending, pendErr := st.Pending(ctx)
	p.Pending, p.Store = len(pending), errors.Join(err, pendErr)
	return p
}

func (a *App) diagnosis(found []doctor.Finding, asJSON bool) error {
	broken, warnings := 0, 0
	for _, f := range found {
		switch f.State {
		case doctor.Broken:
			broken++
		case doctor.Warning:
			warnings++
		}
	}
	if asJSON {
		enc := json.NewEncoder(a.Out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Version  string           `json:"version"`
			At       time.Time        `json:"at"`
			Findings []doctor.Finding `json:"findings"`
		}{a.Version, a.now().UTC(), found}); err != nil {
			return err
		}
	} else {
		w := &page{out: a.Out, colour: a.Colour}
		w.line("smm %s\n", a.Version)
		area := ""
		for _, f := range found {
			if f.Area != area {
				area = f.Area
				w.line("%s", w.paint(bold, clean(area)))
			}
			mark := map[doctor.State]string{doctor.Fine: w.paint(green, "✓"), doctor.Warning: w.paint(yellow, "!"), doctor.Broken: w.paint(red, "✗")}[f.State]
			w.wrappedTo("    ", "  "+mark+" ", f.Text)
			if f.Fix != "" {
				w.wrappedTo("    ", "    "+w.paint(bold, "Fix: "), f.Fix)
			}
		}
		w.line("")
		switch {
		case broken > 0:
			w.line("%s", w.paint(red, fmt.Sprintf("%d to fix, %d to know about", broken, warnings)))
		case warnings > 0:
			w.line("%s", w.paint(yellow, fmt.Sprintf("It works, with %d to know about", warnings)))
		default:
			w.line("%s", w.paint(green, "All is well"))
		}
	}
	if broken > 0 {
		return exit(ExitAction)
	}
	return nil
}
