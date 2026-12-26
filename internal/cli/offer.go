package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// asking puts questions to whoever runs a command.
type asking struct {
	app *App
	in  *bufio.Reader
}

// ask says no when nobody is there.
func (a asking) ask(format string, v ...any) (string, bool) {
	fmt.Fprintf(a.app.Out, "\n"+format, v...)
	line, err := a.in.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(a.app.Out)
		return "", false
	}
	return strings.TrimSpace(line), true
}

func (a asking) yes(format string, v ...any) (yes, there bool) {
	line, there := a.ask(format+" [Y/n] ", v...)
	return there && slices.Contains([]string{"", "y", "yes"}, strings.ToLower(line)), there
}

// inClusters are a verdict's systems that are containers in a cluster, if a setting would settle it.
func inClusters(v triage.Verdict) (collect.Setting, []string) {
	name, ok := strings.CutPrefix(v.Check, "setting ")
	if !ok || v.Verdict != assess.NotSure {
		return collect.Setting{}, nil
	}
	s, err := collect.ParseSetting(name)
	if err != nil {
		return collect.Setting{}, nil
	}
	var out []string
	for _, n := range v.Systems {
		if _, _, ok := collect.ContainerIn(n); ok {
			out = append(out, n)
		}
	}
	return s, out
}

// readInClusters reads a setting with the access of whoever runs smm, once they've said yes, and shows
// it. A second yes is needed before it goes anywhere: to says where. contextOf gives the kubectl context
// for a cluster, or none to skip it. The answers are by system.
func (a asking) readInClusters(ctx context.Context, s collect.Setting, systems []string, to string, contextOf func(cluster string) (string, bool)) (map[string]collect.Found, bool) {
	yes, there := a.yes("Check %s's %s setting on %s now? It only reads it from the ConfigMaps and Secrets that hold it, with your own access to the cluster.", clean(s.Program), clean(s.Name), short(systems))
	if !yes {
		return nil, there
	}
	found := map[string]collect.Found{}
	contexts := map[string]string{}
	for _, system := range systems {
		cluster, container, _ := collect.ContainerIn(system)
		if _, known := contexts[cluster]; !known {
			name, there := contextOf(cluster)
			if !there {
				return nil, false
			}
			contexts[cluster] = name
		}
		if contexts[cluster] == "" {
			continue
		}
		f, err := a.app.Clusters.Setting(ctx, contexts[cluster], container, s)
		if err != nil {
			fmt.Fprintf(a.app.Err, "smm: %s: %s\n", clean(system), clean(err.Error()))
			continue
		}
		found[system] = f
		p := &page{out: a.app.Out}
		p.line("\n%s, from %s:", short([]string{system}), clean(strings.Join(f.From, " and ")))
		p.wrapped("   ", f.Fact.Text)
	}
	if len(found) == 0 {
		return nil, true
	}
	yes, there = a.yes("Send that to %s? Nothing else that was read is sent.", clean(to))
	if !yes {
		return nil, there
	}
	return found, true
}

// offerFromServer offers to read what the server's collectors aren't allowed to. The server keeps the
// answer, so everybody who asks it sees the same.
func offerFromServer(cmd *cobra.Command, app *App, r remote, profile string, rep *triage.Report, w *page) error {
	a := asking{app, bufio.NewReader(app.In)}
	waiting := slices.Clone(rep.Verdicts)
	done := map[string]bool{} // so that the same thing isn't asked twice
	for len(waiting) > 0 {
		v := waiting[0]
		waiting = waiting[1:]
		s, systems := inClusters(v)
		systems = slices.DeleteFunc(systems, func(n string) bool { return done[v.Check+n] })
		if len(systems) == 0 {
			continue
		}
		for _, n := range systems {
			done[v.Check+n] = true
		}
		used := map[string]string{}
		found, there := a.readInClusters(cmd.Context(), s, systems, r.server+", which shows it to Claude", func(cluster string) (string, bool) {
			if name := contextFor(profile, r.server, cluster); name != "" {
				return name, true
			}
			name, there := a.ask("Which kubectl context reaches %s? It's remembered on this machine. [context or Enter to skip] ", clean(cluster))
			used[cluster] = name
			return name, there
		})
		if !there {
			return nil
		}
		var told []string
		for _, n := range systems {
			f, ok := found[n]
			if !ok {
				continue
			}
			err := r.do(cmd.Context(), http.MethodPost, "/api/v1/settings", server.ToldSetting{System: n, Setting: s.Program + " " + s.Name, Image: f.Image, Fact: f.Fact.Text}, nil)
			if err != nil {
				fmt.Fprintf(app.Err, "smm: %s: %s\n", clean(n), clean(err.Error()))
				continue
			}
			told = append(told, n)
			// it's the right cluster, as the server found the same image under that name
			if cluster, _, _ := collect.ContainerIn(n); used[cluster] != "" {
				if err := rememberContext(profile, r.server, cluster, used[cluster]); err != nil {
					fmt.Fprintf(app.Err, "smm: the context couldn't be remembered: %v\n", err)
				}
			}
		}
		if len(told) == 0 {
			continue
		}
		fmt.Fprintf(app.Err, "· asking %s again\n", r.server)
		var after triage.Report
		if err := r.do(cmd.Context(), http.MethodPost, "/api/v1/explain", map[string]any{"cve": rep.CVE, "systems": told}, &after); err != nil {
			if cmd.Context().Err() != nil {
				return err
			}
			fmt.Fprintf(app.Err, "smm: the setting was sent, but the server couldn't check again: %s\n", clean(err.Error()))
			continue
		}
		fmt.Fprintln(app.Out)
		w.systems(after)
		instead(rep, told, after)
		waiting = append(slices.Clone(after.Verdicts), waiting...)
	}
	return nil
}

// instead puts what a later report says about some systems in the place of what was said before.
func instead(rep *triage.Report, systems []string, after triage.Report) {
	var out []triage.Verdict
	for _, v := range rep.Verdicts {
		v.Systems = slices.DeleteFunc(slices.Clone(v.Systems), func(n string) bool { return slices.Contains(systems, n) })
		if len(v.Systems) > 0 {
			out = append(out, v)
		}
	}
	rep.Verdicts = append(out, after.Verdicts...)
	rep.Unseen = append(rep.Unseen, after.Unseen...)
	rep.NotInstalled = append(rep.NotInstalled, after.NotInstalled...)
}

func contextFor(profile, server, cluster string) string {
	l, _, err := savedLogin(profile)
	if err != nil || l.Server != server {
		return ""
	}
	return l.Contexts[cluster]
}

func rememberContext(profile, server, cluster, name string) error {
	l, file, err := savedLogin(profile)
	if err != nil {
		return err
	}
	if l.Server != server {
		return errors.New("the profile was logged in to another server meanwhile")
	}
	if l.Contexts == nil {
		l.Contexts = map[string]string{}
	}
	l.Contexts[cluster] = name
	return l.save(file)
}

func savedLogin(profile string) (login, string, error) {
	name, err := profileName(profile)
	if err != nil {
		return login{}, "", err
	}
	file, err := loginFile(name)
	if err != nil {
		return login{}, "", err
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return login{}, "", err
	}
	var l login
	err = json.Unmarshal(b, &l)
	return l, file, err
}

// save writes a new file and then puts it in place, as half a login would be none.
func (l login) save(file string) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(file+".new", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}
