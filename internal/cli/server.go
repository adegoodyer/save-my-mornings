package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/alert"
	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

func newServer(app *App) *cobra.Command {
	var profile, listen, data, every, tokenFile, role, internalFile, investigator, assessor, claudePath, slackFile string
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run all the time, as the server",
		Long: `Run as the server: read what the CVE list publishes every hour and answer an HTTP API.
It's meant for a container, such as from the Helm chart. Only one may run with a data folder.

Collectors tell it what each system runs, so that it can work out which vulnerabilities affect
them. To add one: smm server invite <name>

The API answers only requests that send the token in --token-file, because what it shows is a
list of weak spots. /healthz needs no token.

With --role investigator or --role assessor it's one of the two parts that use Claude, each in a
pod of its own that only the server talks to. The investigator researches a CVE on the web and is
never told about a system. The assessor weighs one system's facts and can only reach Claude.`,
		Example: `  smm server --data /data --token-file /run/secrets/smm/token`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			heedMemoryLimit("/sys/fs/cgroup")
			path, err := config.Path()
			if err != nil {
				return err
			}
			p, err := config.Load(path, profile)
			if err != nil {
				return err
			}
			between, err := config.Duration(every)
			if err != nil {
				return fmt.Errorf("--every: %w", err)
			}
			if data == "" {
				if data, err = store.Dir("server"); err != nil {
					return err
				}
			}
			internal, err := readToken(internalFile)
			if err != nil {
				return fmt.Errorf("--internal-token-file: %w", err)
			}
			log := slog.New(slog.NewJSONHandler(app.Err, nil))
			code := claude.Code{Command: claudePath, ConfigDir: p.Get("claude.config_dir"), Model: p.Get("claude.model"), Timeout: p.Lasting("claude.timeout")}
			switch role {
			case "investigator", "assessor":
				w := worker(role, code, investigate.NewWeb(filepath.Join(data, "web"), p.Lasting("fresh_for.sources")))
				w.Token, w.Log, w.Version = internal, log, app.Version
				return w.Serve(cmd.Context(), listen)
			case "server":
			default:
				return fmt.Errorf("--role %q: it's server, investigator or assessor", role)
			}
			token, err := readToken(tokenFile)
			if err != nil {
				return fmt.Errorf("--token-file: %w", err)
			}
			web := investigate.NewWeb(filepath.Join(data, "web"), p.Lasting("fresh_for.sources"))
			web.Keep = p.Lasting("keep.downloads")
			// before the database is opened, which may need the space
			if err := web.DropUnfinished(); err != nil {
				log.Error("couldn't delete downloads that were cut off", "error", err.Error())
			}
			st, err := store.Open(data)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			s := &server.Server{
				Store: st, News: web, Every: between, CatchUp: p.Lasting("find.catch_up"), KeepRuns: p.Lasting("keep.runs"),
				Token: token, Log: log, Now: app.now, Version: app.Version, TestEvery: 24 * time.Hour,
				Status: func(ctx context.Context, at time.Time) (any, error) {
					return Load(ctx, st, p.Lasting("fresh_for.checks"), at)
				},
			}
			workers := &http.Client{Timeout: 10 * time.Minute} // a case file with a web search can take minutes
			if investigator != "" {
				s.Investigator = &server.Remote{URL: investigator, Token: internal, Client: workers}
			}
			if assessor != "" {
				s.Assessor = &server.Remote{URL: assessor, Token: internal, Client: workers}
			}
			if (s.Investigator != nil || s.Assessor != nil) && internal == "" {
				return errors.New("--investigator and --assessor need --internal-token-file")
			}
			if s.Proxies, err = config.Prefixes(p.Get("server.trusted_proxies")); err != nil {
				return err
			}
			s.Answers = web.Answers
			s.SilentAfter = p.Lasting("collectors.silent_after")
			if h, ok := server.HeartbeatURL(p.Get("heartbeat.url")); ok {
				s.Heartbeat = h
			} else {
				s.BadHeartbeat = true
				log.Error("heartbeat.url isn't an address starting with https://, so no heartbeat is sent. smm server status shows what to do")
			}
			s.History, s.Mute, s.Unmute = serverCommands(st, p, app)
			if slackFile != "" {
				a, err := alerter(p, st, slackFile, log, app)
				if err != nil {
					return err
				}
				a.Problems = s.Problems
				s.Alert, s.TestAlert = a.Run, a.Test
			}
			if s.Investigator != nil && s.Assessor != nil {
				engine := func() triage.Engine {
					return serverEngine(p, st, web, data, *s.Investigator, *s.Assessor, log, app.now)
				}
				s.Check = serverCheck(p, st, engine(), app.now)
				s.Explain = serverExplain(engine(), st)
			}
			return s.Run(cmd.Context(), listen)
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile's settings to use, if the settings file has more than one")
	cmd.Flags().StringVar(&listen, "listen", ":8080", "the address to serve on")
	cmd.Flags().StringVar(&data, "data", "", "the folder for its database and downloads (default ~/.local/state/smm/server)")
	cmd.Flags().StringVar(&every, "every", "1h", "how long between runs")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "a file with the token that the API asks for. Without it the API is off")
	cmd.Flags().StringVar(&role, "role", "server", "server, investigator or assessor")
	cmd.Flags().StringVar(&internalFile, "internal-token-file", "", "a file with the token that the server and the parts that use Claude share")
	cmd.Flags().StringVar(&investigator, "investigator", "", "the investigator's address, such as http://smm-investigator:8080")
	cmd.Flags().StringVar(&assessor, "assessor", "", "the assessor's address, such as http://smm-assessor:8080")
	cmd.Flags().StringVar(&claudePath, "claude", "claude", "the claude command, for the investigator and the assessor")
	cmd.Flags().StringVar(&slackFile, "slack-webhook-file", "", "a file with the Slack incoming webhook that alerts go to. Without it nothing is sent")
	cmd.AddCommand(newHealthz(app), newServerStatus(app), newTestAlert(app), newInvite(app), newCollectors(app), newRemove(app))
	return cmd
}

func newInstallClaude() *cobra.Command {
	var version, to string
	cmd := &cobra.Command{
		Use:    "install-claude",
		Hidden: true, // for the chart's init containers
		Short:  "Download one release of Claude Code, checked against Anthropic's manifest",
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, err := claude.Install(cmd.Context(), &http.Client{Timeout: 20 * time.Minute}, claude.Downloads, version, claude.Platform(), to)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "installed", path)
			return nil
		},
	}
	cmd.Flags().StringVar(&version, "version", "", "the release, such as 2.1.355")
	cmd.Flags().StringVar(&to, "to", "", "the folder to put it in")
	_ = cmd.MarkFlagRequired("version")
	_ = cmd.MarkFlagRequired("to")
	return cmd
}

// readToken reads the API's token. A short one could be guessed.
func readToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(b))
	if len(token) < 32 {
		return "", errors.New("the token has to be at least 32 characters, such as from: openssl rand -hex 32")
	}
	return token, nil
}

// serverCheck checks the machines that collectors report on, with the same engine as smm check.
// Claude's questions go to the workers: the investigator searches the web about public records
// and the assessor, which has no tools, does everything else.
func serverEngine(p config.Profile, st *store.Store, web *investigate.Web, data string, investigator, assessor server.Remote, log *slog.Logger, now func() time.Time) triage.Engine {
	var projects []match.Project
	for _, src := range p.Sources {
		if !src.Off {
			projects = append(projects, match.Project{Repo: src.GitHub, Names: src.For})
		}
	}
	gate := triage.NewGate(p.Int("claude.parallel"))
	// a collector hears of a question within a minute, so one that takes longer isn't there
	reports := server.Reader{Store: st, Now: now, Wait: 2 * time.Minute}
	read, search := gate.Through(assessor), gate.Through(investigator)
	return triage.Engine{
		Sources:  triage.Public(investigate.Builder{Web: web, Search: search, Read: read, Projects: projects}),
		Searcher: noSuggestions{},
		Projects: projects,
		Reader:   reports,
		Told:     reports.Told,
		Model:    read,
		Gate:     gate,
		Tidy:     web.Tidy,
		Names:    triage.NamesFile(filepath.Join(data, "names.json")),
		Parallel: p.Int("claude.parallel"),
		Say:      func(format string, a ...any) { log.Info(fmt.Sprintf(format, a...)) },
	}
}

// serverCheck checks the machines that collectors report on. Each call to serverEngine has a gate
// of its own, so smm explain on the server doesn't share the hourly check's count of questions.
func serverCheck(p config.Profile, st *store.Store, engine triage.Engine, now func() time.Time) func(context.Context, []config.System) (store.Run, error) {
	return func(ctx context.Context, systems []config.System) (store.Run, error) {
		engine := engine
		engine.Settings = &triage.Settings{} // new each time, as a setting can change
		if err := (server.Reader{Store: st, Now: now}).EndTold(ctx); err != nil {
			return store.Run{}, err
		}
		c, err := engine.Check(ctx, st, systems, triage.For(p, now()))
		c.Calls = c.Asked
		return c.Run, err
	}
}

// noSuggestions stands in for the model that suggests projects to follow, which the server
// doesn't do: it would tell the investigator what the systems run.
type noSuggestions struct{}

func (noSuggestions) Ask(context.Context, string, string, string) (json.RawMessage, error) {
	return nil, errors.New("the server doesn't suggest projects to follow. Use smm sources on your own machine")
}

// worker sets up the investigator or the assessor. Both also answer the server's own questions
// while it checks systems: the investigator's Claude can search the web and the assessor's has
// no tools.
func worker(role string, code claude.Code, web *investigate.Web) *server.Worker {
	if role == "investigator" {
		searching := code
		searching.Search = true
		return &server.Worker{Investigator: &investigate.Builder{Web: web, Search: searching, Read: code}, Model: searching}
	}
	return &server.Worker{Assessor: code, Model: code}
}

// alerter sends to the Slack webhook in file, following the alerts.* settings.
func alerter(p config.Profile, st *store.Store, file string, log *slog.Logger, app *App) (*alert.Alerter, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("--slack-webhook-file: %w", err)
	}
	hook := strings.TrimSpace(string(b))
	if u, err := url.Parse(hook); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("--slack-webhook-file: it should hold a webhook address starting with https://") // never what it holds
	}
	on, _ := config.Urgencies(p.Get("alerts.on")) // checked when the settings were read
	from, until, quiet, _ := config.Hours(p.Get("alerts.quiet_hours"))
	loc, _ := time.LoadLocation(p.Get("alerts.timezone"))
	set := alert.Settings{WakeUrgent: p.Get("alerts.wake_for") == "urgent", Quiet: quiet, From: from, Until: until, Location: loc}
	for _, u := range on {
		set.On = append(set.On, assess.Urgency(u))
	}
	return &alert.Alerter{Store: st, Sender: alert.Slack{URL: hook, Client: &http.Client{Timeout: 30 * time.Second}}, Settings: set, Now: app.now, Log: log, Version: app.Version}, nil
}

// reporting are the machines that report to the server, for smm mute and unmute on a profile that's
// logged in to it.
func reporting(ctx context.Context, st *store.Store) (systems, error) {
	cs, err := st.Collectors(ctx)
	known := systems{where: "a machine that reports to this server. To see them: smm server collectors"}
	for _, c := range cs {
		if c.Removed.IsZero() {
			known.names = append(known.names, c.Name)
		}
	}
	return known, err
}

// serverCommands are smm history, mute and unmute for a profile that's logged in to this server.
// They print here and the output goes back to the machine that asked.
func serverCommands(st *store.Store, p config.Profile, app *App) (
	history func(context.Context, string, bool, bool) ([]byte, error),
	muting func(context.Context, server.MuteRequest) ([]byte, error),
	unmuting func(context.Context, []string) ([]byte, error),
) {
	history = func(ctx context.Context, id string, evidence, asJSON bool) ([]byte, error) {
		var b bytes.Buffer
		w := &page{out: &b, evidence: evidence}
		var err error
		if id != "" {
			err = w.story(ctx, st, cve.Tidy(id), asJSON)
		} else {
			err = w.history(ctx, st, asJSON)
		}
		return b.Bytes(), err
	}
	muting = func(ctx context.Context, m server.MuteRequest) ([]byte, error) {
		known, err := reporting(ctx, st)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		err = mute(ctx, st, &page{out: &b}, app.now(), p.Lasting("mute.longest"), m.Args, m.Until, m.For, m.Reason, known)
		return b.Bytes(), err
	}
	unmuting = func(ctx context.Context, args []string) ([]byte, error) {
		known, err := reporting(ctx, st)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		err = unmute(ctx, st, &page{out: &b}, app.now(), args, known)
		return b.Bytes(), err
	}
	return history, muting, unmuting
}

// serverExplain is smm explain on the machines that report to the server. Nobody is there to say
// yes to reading a setting, so it asks the collector straight away, as the hourly check does. Those
// are the fixed checks, which only read.
func serverExplain(engine triage.Engine, st *store.Store) func(context.Context, string, []string) (any, error) {
	return func(ctx context.Context, id string, names []string) (any, error) {
		reports, err := st.Reports(ctx)
		if err != nil {
			return nil, err
		}
		have := map[string]bool{}
		var all []config.System
		for _, r := range reports {
			have[r.Collector] = true
			if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return owner(n) == r.Collector }) {
				all = append(all, config.System{Name: r.Collector, Collector: r.Collector})
			}
		}
		for _, n := range names {
			if !have[owner(n)] {
				return nil, fmt.Errorf("%s isn't a machine that reports to this server. To see them: smm server collectors", n)
			}
		}
		if len(all) == 0 {
			return nil, errors.New("no collector has reported to this server yet. To add one: smm server invite <name>")
		}
		engine := engine
		engine.Settings = &triage.Settings{}
		if slices.ContainsFunc(names, func(n string) bool { return owner(n) != n }) {
			for _, n := range names {
				if owner(n) == n {
					return nil, fmt.Errorf("name either whole machines and clusters or single containers, but not both. %s is a whole one", n)
				}
			}
			engine.Only = names
		}
		return engine.Explain(ctx, id, all)
	}
}

// owner is the collector that reports a system: the cluster of a container.
func owner(system string) string {
	if cluster, _, ok := collect.ContainerIn(system); ok {
		return cluster
	}
	return system
}

// newHealthz asks a server's health check, for helm test, whose image has nothing else to ask with.
func newHealthz(app *App) *cobra.Command {
	var address string
	var wait time.Duration
	cmd := &cobra.Command{
		Use:    "healthz",
		Short:  "Ask a server's health check",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ask := func() (string, error) {
				req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, address, nil)
				if err != nil {
					return "", err
				}
				resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
				if err != nil {
					return "", err
				}
				defer func() { _ = resp.Body.Close() }()
				var h struct {
					OK      bool   `json:"ok"`
					Version string `json:"version"`
				}
				if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&h); err != nil || resp.StatusCode != http.StatusOK || !h.OK {
					return "", fmt.Errorf("%s isn't healthy: %s", address, resp.Status)
				}
				return h.Version, nil
			}
			// straight after an install the server may not be listening yet, so keep asking for a while
			deadline := time.Now().Add(wait)
			for {
				v, err := ask()
				if err == nil {
					fmt.Fprintf(app.Out, "%s is healthy, version %s\n", address, v)
					return nil
				}
				if time.Now().After(deadline) || cmd.Context().Err() != nil {
					return err
				}
				time.Sleep(2 * time.Second)
			}
		},
	}
	cmd.Flags().StringVar(&address, "url", "http://localhost:8080/healthz", "the health check's address")
	cmd.Flags().DurationVar(&wait, "wait", 0, "how long to keep asking while it doesn't answer, such as 60s")
	return cmd
}
