package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// remote talks to a server's API.
type remote struct {
	server, token string
	client        *http.Client
}

func (r remote) do(ctx context.Context, method, path string, body, out any) error {
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(r.server, "/")+path, in)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("%s answered %s", r.server, resp.Status)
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

// checkServer refuses an address that would send a token in the clear, other than to this machine.
func checkServer(server string) error {
	if server == "" {
		return errors.New("which server? Give --server or set SMM_SERVER, such as https://smm.example.com")
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" {
		return fmt.Errorf("%q isn't a server's address, such as https://smm.example.com", server)
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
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
	Server string `json:"server"`
	Name   string `json:"name"`
	Key    string `json:"key"`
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
	cmd := &cobra.Command{
		Use:   "collector",
		Short: "Report on the machine it runs on to a server",
		Long: `Report on the machine it runs on to a server. So far it can join a server and check that its key
works. Reporting what the machine runs comes next.`,
	}
	cmd.PersistentFlags().StringVar(&file, "file", "", "where it keeps its server, name and key (default ~/.config/smm/collector.json or $SMM_COLLECTOR_FILE)")
	client := &http.Client{Timeout: time.Minute}

	join := &cobra.Command{
		Use:     "join <server> <code>",
		Short:   "Join a server with a code from smm server invite",
		Example: `  smm collector join https://smm.example.com smm-K7QX-M2PF-9TRB-W4HJ`,
		Args:    cobra.ExactArgs(2),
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
			var got joined
			r := remote{server: args[0], client: client}
			if err := r.do(cmd.Context(), http.MethodPost, "/collector/v1/join", map[string]string{"code": args[1]}, &got); err != nil {
				return err
			}
			got.Server = strings.TrimSuffix(args[0], "/")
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
			path, err := collectorFile(file)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(path)
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("this machine hasn't joined a server, as there's no %s. To join: smm collector join <server> <code>", path)
			} else if err != nil {
				return err
			}
			var j joined
			if err := json.Unmarshal(b, &j); err != nil || j.Key == "" {
				return fmt.Errorf("%s isn't what smm collector join wrote", path)
			}
			var out struct{ Name, Server string }
			if err := (remote{server: j.Server, token: j.Key, client: client}).do(cmd.Context(), http.MethodGet, "/collector/v1/check", nil, &out); err != nil {
				return err
			}
			fmt.Fprintf(app.Out, "✓ %s knows this collector as %s\n", j.Server, out.Name)
			return nil
		},
	}
	cmd.AddCommand(join, check)
	return cmd
}
