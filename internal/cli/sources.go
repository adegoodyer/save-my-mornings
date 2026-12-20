package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// builtIn are the sources that every profile has.
var builtIn = [][2]string{
	{"CVE list", "every new and changed CVE"},
	{"GitHub's reviewed advisories", "libraries, also those with no CVE number"},
	{"Debian, Ubuntu, Alpine, Wolfi, Red Hat and SUSE", "what each has fixed"},
	{"OSV", "which versions of a library are affected"},
	{"CISA, Nuclei, Metasploit, Exploit-DB and GitHub", "whether there's an exploit"},
	{"the vendor's own page and the web", "conditions and workarounds, for what would be an alert"},
}

func newSources(app *App) *cobra.Command {
	var profile string
	var asJSON bool
	load := func() (string, config.Profile, error) {
		path, err := config.Path()
		if err != nil {
			return "", config.Profile{}, err
		}
		p, err := config.Load(path, profile)
		return path, p, err
	}
	list := func(*cobra.Command, []string) error {
		_, p, err := load()
		if err != nil {
			return err
		}
		if asJSON {
			return app.json(struct {
				Followed []config.Source `json:"followed"`
			}{append([]config.Source{}, p.Sources...)})
		}
		w := &page{out: app.Out, colour: app.Colour}
		w.line("%s", w.paint(bold, "Built in"))
		for _, b := range builtIn {
			w.line("  %s: %s", b[0], b[1])
		}
		w.line("\n%s", w.paint(bold, "Projects you follow"))
		none := true
		for _, s := range p.Sources {
			none = false
			switch {
			case s.Off:
				w.line("  %s  %s", clean(s.GitHub), w.paint(faint, "off"))
			default:
				w.wrappedTo("      ", "  "+clean(s.GitHub)+"  ", strings.Join(s.For, ", "))
			}
		}
		if none {
			w.line("  None. To see which are worth it: smm sources suggest")
		}
		return nil
	}
	cmd := &cobra.Command{
		Use:   "sources",
		Short: "Show and choose where the news comes from",
		Long: `Show where news about vulnerabilities comes from and choose which projects on GitHub to follow.

About half of the advisories that projects publish on their own pages never get a CVE number,
so no public list has them. Following a project means that smm check reads its page too. GitHub
can tell which pages you read.`,
		Args: cobra.NoArgs,
		RunE: list,
	}
	cmd.PersistentFlags().StringVarP(&profile, "profile", "p", "", "which profile in your settings file")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it as JSON")
	add := &cobra.Command{
		Use:   "add <owner/project> [software...]",
		Short: "Follow a project on GitHub",
		Long: `Follow the advisories of a project on GitHub. The software is what it's called on your systems,
such as an image's name. A Go program is recognised without that. Adding one again replaces it.`,
		Example: "  smm sources add argoproj/argo-cd\n  smm sources add janeczku/calibre-web calibre-web",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			path, p, err := load()
			if err != nil {
				return err
			}
			return config.Follow(path, p.Name, config.Source{GitHub: args[0], For: args[1:]})
		},
	}
	remove := &cobra.Command{
		Use:   "remove <owner/project>",
		Short: "Stop following a project",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			path, p, err := load()
			if err != nil {
				return err
			}
			return config.Unfollow(path, p.Name, args[0])
		},
	}
	var suggestJSON bool
	suggest := &cobra.Command{
		Use:   "suggest",
		Short: "Find projects worth following, from what you run",
		Long: `Read your systems, find the projects behind what they run and show those that publish advisories.
You're asked about each one and nothing is followed without a yes.

It sends the names of public images and programs to Claude, which searches the web for them.
Images from a private registry are left out and the names of your systems are never sent.
It reads each project's page on GitHub before it asks you, so GitHub can tell which ones it
found. If you don't want that, use smm sources add instead.

GitHub allows 60 requests an hour without a login, which may not be enough. With yours:
  GITHUB_TOKEN=$(gh auth token) smm sources suggest`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, p, err := load()
			if err != nil {
				return err
			}
			if len(p.Systems) == 0 {
				return fmt.Errorf("there's nothing to look at yet, as %s has no systems. To set it up: smm config init", path)
			}
			engine, err := app.Engine(p, func(format string, a ...any) { fmt.Fprintf(app.Err, "· "+format+"\n", a...) })
			if err != nil {
				return err
			}
			s, err := engine.Suggest(cmd.Context(), p.Systems, p.Sources, app.now())
			if err != nil {
				return err
			}
			if suggestJSON {
				return app.json(s)
			}
			return app.choose(cmd.Context(), s, path, p)
		},
	}
	suggest.Flags().BoolVar(&suggestJSON, "json", false, "print it as JSON and ask nothing")
	cmd.AddCommand(suggest, add, remove)
	return cmd
}

func (a *App) json(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// choice asks until it gets y, n or never. It isn't ok if there's nobody there any more or
// they pressed Ctrl+C.
func choice(ctx context.Context, out io.Writer, in *bufio.Reader, question string) (answer string, ok bool) {
	for {
		fmt.Fprint(out, question)
		typed := make(chan string, 1)
		go func() { // reading can't be interrupted, so it's left behind
			defer close(typed)
			if line, err := in.ReadString('\n'); err == nil || line != "" {
				typed <- line
			}
		}()
		var line string
		select {
		case <-ctx.Done():
		case line, ok = <-typed:
		}
		if !ok {
			fmt.Fprintln(out)
			return "", false
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "", "y", "yes":
			return "y", true
		case "n", "no":
			return "n", true
		case "never":
			return "never", true
		}
		fmt.Fprintln(out, "   Please answer y, n or never")
	}
}

// choose shows what was found and asks about each one.
func (a *App) choose(ctx context.Context, s triage.Suggestions, path string, p config.Profile) error {
	w := &page{out: a.Out, colour: a.Colour}
	if len(s.Found) == 0 {
		w.line("No new projects to follow")
	} else {
		w.line("%s\n", w.paint(bold, fmt.Sprintf("%d projects publish advisories about what you run that have no CVE number", len(s.Found))))
	}
	if n := len(s.Unread); n > 0 {
		w.wrapped("!  ", fmt.Sprintf("GitHub's hourly limit was reached before %d projects could be read: %s", n, few(s.Unread, 12)))
		if os.Getenv("GITHUB_TOKEN") == "" && os.Getenv("GH_TOKEN") == "" {
			w.line("   To include them, stop here with Ctrl+C and use your GitHub login, which has a higher limit:")
			w.line("   GITHUB_TOKEN=$(gh auth token) smm sources suggest\n")
		} else {
			w.line("   To include them, run this again in an hour\n")
		}
	}
	if a.Ask && len(s.Found) > 0 {
		w.wrappedTo("", "", "Projects often announce vulnerabilities on their own GitHub page that never get a CVE number, so smm doesn't hear about them. If you follow a project, smm check reads its page too.")
		w.line("")
		w.wrappedTo("", "", "Press Enter to follow a project, type n to skip it for now or never to stop it being suggested. Nothing is saved until you've answered for all of them.")
		w.line("")
	}
	in := bufio.NewReader(a.In)
	var chosen []config.Source
	stopped := false
	for _, f := range s.Found {
		w.line("%s", w.paint(bold, clean(f.Repo)))
		w.line("   %d in the last year, %d with no CVE number", f.Published, f.Unnumbered)
		w.wrapped("   ", "Newest: "+f.Latest+", "+f.LatestOn)
		if len(f.Names) > 0 {
			w.wrapped("   ", "Here: "+few(f.Names, 4))
		}
		if !a.Ask {
			w.line("   To follow it: smm sources add %s\n", clean(strings.Join(slices.Concat([]string{f.Repo}, f.Names), " ")))
			continue
		}
		answer, ok := choice(ctx, a.Out, in, "   Follow it? [Y/n/never] ")
		if !ok {
			stopped = true
			break
		}
		if answer != "n" {
			chosen = append(chosen, config.Source{GitHub: f.Repo, For: f.Names, Off: answer == "never"})
		}
		w.line("")
	}
	if n := len(s.Covered); n > 0 {
		w.wrapped("·  ", fmt.Sprintf("%d more gave every one of the last year a CVE number, so there's no need to follow them: %s", n, few(s.Covered, 6)))
	}
	if n := len(s.Quiet); n > 0 {
		w.wrapped("·  ", fmt.Sprintf("%d more have published none so far: %s", n, few(s.Quiet, 6)))
	}
	if n := len(s.Unknown); n > 0 {
		w.wrapped("·  ", fmt.Sprintf("No project on GitHub was found for %d: %s", n, few(s.Unknown, 6)))
	}
	if s.Private > 0 {
		w.wrapped("·  ", fmt.Sprintf("%d images from a private registry weren't looked for, as their names stay here. To follow one's project: smm sources add <owner/project> <image>", s.Private))
	}
	for _, u := range s.Unseen {
		w.line("%s  %s  %s", w.paint(yellow, "!"), clean(u.System), w.paint(yellow, "not read: "+clean(u.Why)))
	}
	for _, g := range s.Gaps {
		w.wrapped("!  ", g)
	}
	if stopped {
		return errors.New("stopped, with nothing written")
	}
	if len(chosen) == 0 {
		return nil
	}
	if err := config.Follow(path, p.Name, chosen...); err != nil {
		return err
	}
	followed := 0
	for _, c := range chosen {
		if !c.Off {
			followed++
		}
	}
	if followed > 0 {
		w.line("\nFollowing %d more. The next smm check reads all that they've published, so it takes longer", followed)
	}
	return nil
}
