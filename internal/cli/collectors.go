package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/alert"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// remote talks to a server's API.
type remote struct {
	server, token string
	client        *http.Client
	headers       map[string]string // for whatever checks requests before the server, such as an access proxy
}

// statusError is a server's refusal, with its reason.
type statusError struct {
	code int
	why  string
}

func (e statusError) Error() string { return e.why }

// refused reports whether the server won't have this collector any more, so trying again is pointless.
func refused(err error) bool {
	var s statusError
	return errors.As(err, &s) && (s.code == http.StatusUnauthorized || s.code == http.StatusForbidden)
}

func (r remote) do(ctx context.Context, method, path string, body, out any) error {
	var in []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		in = b
	}
	return r.send(ctx, method, path, "application/json", in, out)
}

// send is do with a body that's already in its final form, such as a package list.
func (r remote) send(ctx context.Context, method, path, contentType string, body []byte, out any) error {
	var in io.Reader
	if body != nil {
		in = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(r.server, "/")+path, in)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20)) // a report or a history can be large
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return statusError{resp.StatusCode, e.Error}
		}
		return statusError{resp.StatusCode, fmt.Sprintf("%s answered %s", r.server, resp.Status)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// serverFlags are how the commands that manage a server find it: --server and the API's token.
type serverFlags struct{ server, tokenFile string }

func (f *serverFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.server, "server", "", "the server's address, such as https://smm.example.com (default $SMM_SERVER)")
	cmd.Flags().StringVar(&f.tokenFile, "token-file", "", "a file with the server's API token (default the token in $SMM_SERVER_TOKEN)")
}

func (f serverFlags) remote() (remote, error) {
	server := f.server
	if server == "" {
		server = os.Getenv("SMM_SERVER")
	}
	if server == "" && f.tokenFile == "" && os.Getenv("SMM_SERVER_TOKEN") == "" {
		// smm login, for the profile in use
		if r, ok, err := loggedIn(""); err == nil && ok {
			return r, nil
		}
	}
	if err := checkServer(server); err != nil {
		return remote{}, err
	}
	token := os.Getenv("SMM_SERVER_TOKEN")
	if f.tokenFile != "" {
		b, err := os.ReadFile(f.tokenFile)
		if err != nil {
			return remote{}, fmt.Errorf("--token-file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return remote{}, errors.New("which token? Give --token-file or set SMM_SERVER_TOKEN to the server's API token")
	}
	return remote{server: server, token: token, client: &http.Client{Timeout: time.Minute}}, nil
}

// checkServer refuses an address that would send a token in the clear, other than to this machine or to
// a service of the Kubernetes cluster that this runs in, whose names end in .svc.
func checkServer(server string) error {
	if server == "" {
		return errors.New("which server? Give --server or set SMM_SERVER, such as https://smm.example.com")
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" {
		return fmt.Errorf("%q isn't a server's address, such as https://smm.example.com", server)
	}
	h := u.Hostname()
	local := h == "localhost" || h == "127.0.0.1" || strings.HasSuffix(h, ".svc") || strings.HasSuffix(h, ".svc.cluster.local")
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return fmt.Errorf("%s isn't https, so the token would be sent in the clear", server)
	}
	return nil
}

func newInvite(app *App) *cobra.Command {
	var f serverFlags
	cmd := &cobra.Command{
		Use:   "invite <name>",
		Short: "Make a code that lets one collector join, once, within an hour",
		Long: `Make a code that lets a collector join the server. It works once, within an hour, and the
collector is known by the name given here. On the machine the collector runs on:

  smm collector join <server> <code>`,
		Example: `  smm server invite monitor --server https://smm.example.com`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := f.remote()
			if err != nil {
				return err
			}
			var out struct {
				Name, Code string
				Expires    time.Time
			}
			if err := r.do(cmd.Context(), http.MethodPost, "/api/v1/invites", map[string]string{"name": args[0]}, &out); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "Code for %s: %s\nIt works once, until %s. On that machine run:\n\n  smm collector join %s %s\n",
				out.Name, out.Code, out.Expires.Local().Format("15:04"), r.server, out.Code)
			return nil
		},
	}
	f.add(cmd)
	return cmd
}

func newCollectors(app *App) *cobra.Command {
	var f serverFlags
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "collectors",
		Short: "Show the collectors that have joined and when each was last heard from",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := f.remote()
			if err != nil {
				return err
			}
			var all []store.Collector
			if err := r.do(cmd.Context(), http.MethodGet, "/api/v1/collectors", nil, &all); err != nil {
				return err
			}
			if asJSON {
				return app.json(all)
			}
			if len(all) == 0 {
				fmt.Fprintln(app.Out, "No collectors have joined. To add one: smm server invite <name>")
				return nil
			}
			w := &page{out: app.Out, colour: app.Colour}
			for _, c := range all {
				heard := "not heard from yet"
				if !c.Seen.IsZero() {
					heard = "last heard from " + ago(app.now().Sub(c.Seen))
				}
				if c.Kind == store.KindUpload {
					heard = "package list uploaded " + ago(app.now().Sub(c.Reported))
				}
				if !c.Removed.IsZero() {
					heard = "removed " + c.Removed.Local().Format("2 January")
				}
				w.line("%-20s joined %s, %s", clean(c.Name), c.Joined.Local().Format("2 January"), heard)
			}
			return nil
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVar(&asJSON, "json", false, "print it as JSON")
	return cmd
}

func newRemove(app *App) *cobra.Command {
	var f serverFlags
	cmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Take a collector's key away at once. Its history stays",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := f.remote()
			if err != nil {
				return err
			}
			if err := r.do(cmd.Context(), http.MethodDelete, "/api/v1/collectors/"+url.PathEscape(args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "Removed %s. Its key doesn't work any more and its history stays.\n", args[0])
			return nil
		},
	}
	f.add(cmd)
	return cmd
}

// joined is what a collector keeps: where its server is, its name and its key. Only its own user
// can read it.
type joined struct {
	Server  string   `json:"server"`
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Headers []header `json:"headers,omitempty"`
}

// header is one that every request carries, for whatever checks requests before they reach the
// server. Its value is read from a file or an environment variable each time, so that the
// secret it usually is stays out of this file.
type header struct {
	Name string `json:"name"`
	File string `json:"file,omitempty"`
	Env  string `json:"env,omitempty"`
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

// parseHeader reads Name=file:/path or Name=env:VARIABLE.
func parseHeader(s string) (header, error) {
	name, from, _ := strings.Cut(s, "=")
	kind, where, _ := strings.Cut(from, ":")
	h := header{Name: name}
	switch {
	case !headerName.MatchString(name):
		return h, fmt.Errorf("--header %q: give it as Name=file:/path or Name=env:VARIABLE", s)
	case strings.EqualFold(name, "Authorization"):
		return h, errors.New("--header: Authorization carries the collector's key, so it can't be set")
	case kind == "file" && where != "":
		h.File = where
	case kind == "env" && where != "":
		h.Env = where
	default:
		return h, fmt.Errorf("--header %q: give it as Name=file:/path or Name=env:VARIABLE", s)
	}
	return h, nil
}

func resolve(hs []header) (map[string]string, error) {
	out := map[string]string{}
	for _, h := range hs {
		var v string
		if h.File != "" {
			b, err := os.ReadFile(h.File)
			if err != nil {
				return nil, fmt.Errorf("the %s header: %w", h.Name, err)
			}
			v = strings.TrimSpace(string(b))
		} else {
			v = os.Getenv(h.Env)
		}
		if v == "" {
			return nil, fmt.Errorf("the %s header would be empty: put its value in %s", h.Name, cmpOr(h.File, "$"+h.Env))
		}
		out[h.Name] = v
	}
	return out, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// load reads what smm collector join wrote and gives a client for the server.
func load(file string, client *http.Client) (joined, remote, error) {
	path, err := collectorFile(file)
	if err != nil {
		return joined{}, remote{}, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return joined{}, remote{}, fmt.Errorf("this machine hasn't joined a server, as there's no %s. To join: smm collector join <server> <code>", path)
	} else if err != nil {
		return joined{}, remote{}, err
	}
	var j joined
	if err := json.Unmarshal(b, &j); err != nil || j.Key == "" {
		return joined{}, remote{}, fmt.Errorf("%s isn't what smm collector join wrote", path)
	}
	// joining through a port-forward writes an address that only worked there
	j.Server = cmp.Or(strings.TrimSuffix(os.Getenv("SMM_COLLECTOR_SERVER"), "/"), j.Server)
	if err := checkServer(j.Server); err != nil {
		return joined{}, remote{}, err
	}
	headers, err := resolve(j.Headers)
	if err != nil {
		return joined{}, remote{}, err
	}
	return j, remote{server: j.Server, token: j.Key, client: client, headers: headers}, nil
}

func collectorFile(file string) (string, error) {
	if file != "" {
		return file, nil
	}
	if f := os.Getenv("SMM_COLLECTOR_FILE"); f != "" {
		return f, nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "smm", "collector.json"), err
}

func newCollector(app *App) *cobra.Command {
	var file string
	var headers []string
	cmd := &cobra.Command{
		Use:   "collector",
		Short: "Report on the machine it runs on to a server",
		Long: `Report on the machine it runs on to a server. Join once with a code from smm server invite, then
leave smm collector run running, such as with systemd.`,
	}
	cmd.PersistentFlags().StringVar(&file, "file", "", "where it keeps its server, name and key (default ~/.config/smm/collector.json or $SMM_COLLECTOR_FILE)")
	client := &http.Client{Timeout: time.Minute}

	join := &cobra.Command{
		Use:   "join <server> <code>",
		Short: "Join a server with a code from smm server invite",
		Long: `Join a server with a code from smm server invite. The key it gets is kept in a file that only
this user can read.

If something checks requests before they reach the server, such as an access proxy, give the
headers it needs with --header. Each value is read from a file or an environment variable
whenever the collector talks to the server, so the secret isn't copied anywhere.`,
		Example: `  smm collector join https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ
  smm collector join https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ \
    --header CF-Access-Client-Id=env:ACCESS_ID --header CF-Access-Client-Secret=file:/etc/smm/access-secret`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := collectorFile(file)
			if err != nil {
				return err
			}
			if _, err := os.Stat(path); err == nil {
				return fmt.Errorf("%s says it has joined a server already. To join again, delete it first", path)
			}
			if err := checkServer(args[0]); err != nil {
				return err
			}
			var hs []header
			for _, h := range headers {
				parsed, err := parseHeader(h)
				if err != nil {
					return err
				}
				hs = append(hs, parsed)
			}
			extra, err := resolve(hs)
			if err != nil {
				return err
			}
			var got joined
			r := remote{server: args[0], client: client, headers: extra}
			if err := r.do(cmd.Context(), http.MethodPost, "/collector/v1/join", map[string]string{"code": args[1]}, &got); err != nil {
				return err
			}
			got.Server, got.Headers = strings.TrimSuffix(args[0], "/"), hs
			b, err := json.MarshalIndent(got, "", "  ")
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "Joined %s as %s. Its key is in %s, which only this user can read.\n", got.Server, got.Name, path)
			return nil
		},
	}

	check := &cobra.Command{
		Use:   "check",
		Short: "See that this collector's key works",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			j, r, err := load(file, client)
			if err != nil {
				return err
			}
			var out struct{ Name, Server string }
			if err := r.do(cmd.Context(), http.MethodGet, "/collector/v1/check", nil, &out); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "✓ %s knows this collector as %s\n", j.Server, out.Name)
			return nil
		},
	}
	join.Flags().StringArrayVar(&headers, "header", nil, "a header every request carries, as Name=file:/path or Name=env:VARIABLE")

	var once, docker, cluster bool
	var dns, scannerAt, nodes, nodesAt string
	run := &cobra.Command{
		Use:   "run",
		Short: "Report what this machine runs and answer the server's questions, until stopped",
		Long: `Report what this machine runs to the server once a day and whenever its packages change. It also
answers the server's questions about settings from the fixed list built into smm.

It only reads and needs no administrator rights. What it sends is the same as smm check reads
over SSH: names and versions, the kernel and its modules, which programs are running and which
ports are open, but never their arguments or anything from a settings file beyond the lines asked for.

With --once it reports, answers anything waiting and stops, such as for a timer instead of a service.

With --docker or SMM_COLLECTOR_DOCKER=true it also reports what's in each running container,
read through Docker's socket with Syft. Using that socket is as good as being an administrator,
so it's off unless you turn it on and add the collector's user to the docker group.

With --cluster or SMM_COLLECTOR_CLUSTER=true it reports the Kubernetes cluster it runs in instead of
a machine: which images run, how they can be reached and a few settings of well-known programs. It
never reads Secrets. It looks every 15 minutes and reports when something has changed.

What's in those images comes from Trivy Operator's package lists, if the cluster has it. With --scanner or
SMM_COLLECTOR_SCANNER the other images are read from their registries by smm collector scanner,
which runs beside the collector in the same pod. Without either, they're reported as not checked.

With --nodes or SMM_COLLECTOR_NODES it also listens for smm collector node, which reads the kernel of
the node it runs on. Give the name of the service account those pods run as, in this pod's own
namespace. Kubernetes is asked whether each one really is what it says.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, r, err := load(file, &http.Client{Timeout: 2 * time.Minute}) // a held request for questions lasts 50 seconds
			if err != nil {
				return err
			}
			c := &collecting{remote: r, version: app.Version, say: func(format string, a ...any) { fmt.Fprintf(app.Err, format+"\n", a...) }}
			docker = docker || os.Getenv("SMM_COLLECTOR_DOCKER") == "true"
			cluster = cluster || os.Getenv("SMM_COLLECTOR_CLUSTER") == "true"
			dns = cmp.Or(dns, os.Getenv("SMM_COLLECTOR_DNS"))
			scannerAt = cmp.Or(scannerAt, os.Getenv("SMM_COLLECTOR_SCANNER"))
			nodes = cmp.Or(nodes, os.Getenv("SMM_COLLECTOR_NODES"))
			nodesAt = cmp.Or(nodesAt, os.Getenv("SMM_COLLECTOR_NODES_LISTEN"), nodesPort)
			switch {
			case nodes != "" && !cluster:
				return errors.New("--nodes only goes with --cluster")
			case nodes != "" && once:
				return errors.New("--nodes doesn't go with --once, as the nodes' collectors need something that keeps running")
			case docker && cluster:
				return errors.New("--docker is for a machine and --cluster for a Kubernetes cluster, so use one collector for each")
			case dns != "" && !cluster:
				return errors.New("--dns only goes with --cluster")
			case scannerAt != "" && !cluster:
				return errors.New("--scanner only goes with --cluster")
			case docker:
				c.docker = &collect.Docker{}
			case cluster:
				cache, err := os.UserCacheDir()
				if err != nil {
					return err
				}
				c.images = &collect.Images{Dir: filepath.Join(cache, "smm", "images"), Say: c.say}
				c.recent = &collect.ShortLived{For: 48 * time.Hour, Images: c.images}
				if scannerAt != "" {
					if err := scannerURL(scannerAt); err != nil {
						return err
					}
					c.images.Scan = askScanner(scannerAt, &http.Client{Timeout: scanFor + time.Minute, Transport: &http.Transport{}})
				}
				api, err := collect.InCluster(dns, c.images)
				if err != nil {
					return err
				}
				if nodes != "" {
					c.nodes = make(chan struct{}, 1)
					api.Nodes = &collect.Nodes{Changed: func() { poke(c.nodes) }}
					desk := &nodeDesk{nodes: api.Nodes, say: c.say, whose: func(ctx context.Context, token string) (string, error) { return api.NodeOf(ctx, token, nodes) }}
					if err := desk.serve(cmd.Context(), nodesAt); err != nil {
						return err
					}
				}
				c.cluster = api.Read
			}
			if once {
				return c.once(cmd.Context())
			}
			return c.run(cmd.Context())
		},
	}
	run.Flags().BoolVar(&once, "once", false, "report and answer once, then stop")
	run.Flags().BoolVar(&docker, "docker", false, "also report the containers on this machine, through Docker's socket (default $SMM_COLLECTOR_DOCKER)")
	run.Flags().BoolVar(&cluster, "cluster", false, "report the Kubernetes cluster this runs in instead of a machine (default $SMM_COLLECTOR_CLUSTER)")
	run.Flags().StringVar(&dns, "dns", "", "with --cluster, the address of a DNS server outside it, to tell which names lead to it from the internet. It's sent the names of your routes (default $SMM_COLLECTOR_DNS)")
	run.Flags().StringVar(&scannerAt, "scanner", "", "with --cluster, the address of smm collector scanner in the same pod, such as http://"+scannerPort+" (default $SMM_COLLECTOR_SCANNER)")
	run.Flags().StringVar(&nodes, "nodes", "", "with --cluster, also listen for the collectors on its nodes, which run as this service account (default $SMM_COLLECTOR_NODES)")
	run.Flags().StringVar(&nodesAt, "nodes-listen", "", "the address to listen on for them (default $SMM_COLLECTOR_NODES_LISTEN or "+nodesPort+")")
	cmd.AddCommand(join, check, run, newScanner(app), newNode(app))
	return cmd
}

func newServerStatus(app *App) *cobra.Command {
	var f serverFlags
	var all bool
	var s shape
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show what needs you on the systems the server checks",
		Long: `Show what's open on the systems whose collectors report to the server, the same way as smm status.

Exit codes: 0 nothing needs you, 1 something does, 2 it isn't known.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := f.remote()
			if err != nil {
				return err
			}
			var sum Summary
			if err := r.do(cmd.Context(), http.MethodGet, "/api/v1/status", nil, &sum); err != nil {
				return err
			}
			if err := app.show(sum, s, all); err != nil {
				return err
			}
			var last struct {
				Asked int `json:"questions_to_claude"`
				Day   int `json:"questions_in_a_day"`
			}
			if !s.json && r.do(cmd.Context(), http.MethodGet, "/api/v1/runs/latest", nil, &last) == nil {
				fmt.Fprintf(app.Out, "\nThe server's last check asked Claude %s. It asked %s in the last 24 hours.\n", questions(last.Asked), questions(last.Day))
			}
			if !s.json {
				showProblems(cmd.Context(), app, r)
			}
			return sum.outcome()
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVarP(&all, "all", "a", false, "also show what can wait")
	s.flags(cmd)
	return cmd
}

func questions(n int) string {
	if n == 1 {
		return "1 question"
	}
	return fmt.Sprintf("%d questions", n)
}

func newTestAlert(app *App) *cobra.Command {
	var f serverFlags
	cmd := &cobra.Command{
		Use:   "test-alert",
		Short: "Send a test message to the server's Slack channel",
		Long: `Send a message that says it's a test to the Slack channel that the server's alerts go to, to
check its webhook without waiting for a real vulnerability.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := f.remote()
			if err != nil {
				return err
			}
			if err := r.do(cmd.Context(), http.MethodPost, "/api/v1/alerts/test", nil, nil); err != nil {
				return err
			}
			fmt.Fprintln(app.Out, "Sent. It should be in the server's Slack channel now.")
			return nil
		},
	}
	f.add(cmd)
	return cmd
}

func newUpload(app *App) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "upload <package list>",
		Short: "Send the server a package list, from somewhere a collector can't run",
		Long: `Send the server a list of the packages in an application, for somewhere a collector can't run,
such as CI or a serverless function. The list is a CycloneDX document in JSON, which Syft, Trivy
and cdxgen write. It replaces the last one. The server checks it every hour like any machine.

It uses a key like a collector's, so that it can only replace its own list. Get one once on your
own machine, then keep the file that smm collector join writes as a secret in CI:
  smm server invite shop-api
  smm collector join https://smm.example.com <code> --file shop-api.json

In CI, give the file with --file or SMM_COLLECTOR_FILE. Use - to read the list from standard input.`,
		Example: `  syft scan ghcr.io/acme/shop-api:2.4.1 -o cyclonedx-json > sbom.json
  smm upload sbom.json --file shop-api.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var raw []byte
			var err error
			if args[0] == "-" {
				raw, err = io.ReadAll(io.LimitReader(app.In, server.MaxReport+1))
			} else {
				raw, err = os.ReadFile(args[0])
			}
			if err != nil {
				return err
			}
			if len(raw) > server.MaxReport {
				return errors.New("the package list is over 16 MB, which is more than the server takes")
			}
			inv, err := collect.ParseCycloneDX("this list", raw)
			if err != nil {
				return fmt.Errorf("%s can't be read: %w", args[0], err)
			}
			j, r, err := load(file, &http.Client{Timeout: 2 * time.Minute})
			if err != nil {
				return err
			}
			if r.headers == nil {
				r.headers = map[string]string{}
			}
			r.headers["X-Smm-Version"] = app.Version
			var out struct{ Packages int }
			if err := r.send(cmd.Context(), http.MethodPost, "/collector/v1/upload", "application/vnd.cyclonedx+json", raw, &out); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "Sent %d packages to %s as %s. It checks them in its next hourly run.\n", out.Packages, j.Server, j.Name)
			for _, g := range inv.Gaps {
				fmt.Fprintf(app.Err, "Gap: %s\n", g)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "the key's file from smm collector join (default ~/.config/smm/collector.json or $SMM_COLLECTOR_FILE)")
	return cmd
}

// showProblems lists what's wrong with smm itself on a server, with what to do about each.
func showProblems(ctx context.Context, app *App, r remote) {
	var ps []alert.Problem
	if r.do(ctx, http.MethodGet, "/api/v1/problems", nil, &ps) != nil || len(ps) == 0 {
		return
	}
	w := &page{out: app.Out, colour: app.Colour}
	w.line("\n%s", w.paint(bold, "smm itself"))
	for _, p := range ps {
		w.line("%s  %s", w.paint(yellow, "!"), clean(p.Title))
		if p.What != "" {
			w.wrappedTo("   ", "   ", p.What)
		}
		w.wrappedTo("   ", "   ", "To fix it: "+p.Do)
	}
}
