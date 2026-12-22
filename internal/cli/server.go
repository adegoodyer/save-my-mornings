package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

func newServer(app *App) *cobra.Command {
	var profile, listen, data, every, tokenFile string
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run all the time, as the server",
		Long: `Run as the server: read what the CVE list publishes every hour and answer an HTTP API.
It's meant for a container, such as from the Helm chart. Only one may run with a data folder.

Collectors, which tell it what each system runs, aren't built yet, so it doesn't match
anything with your systems so far.

The API answers only requests that send the token in --token-file, because what it shows is a
list of weak spots. /healthz needs no token.`,
		Example: `  smm server --data /data --token-file /run/secrets/smm/token`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			token, err := readToken(tokenFile)
			if err != nil {
				return err
			}
			st, err := store.Open(data)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			web := investigate.NewWeb(filepath.Join(data, "web"), p.Lasting("fresh_for.sources"))
			web.Keep = p.Lasting("keep.downloads")
			s := &server.Server{
				Store: st, News: web, Every: between, CatchUp: p.Lasting("find.catch_up"), KeepRuns: p.Lasting("keep.runs"),
				Token: token, Log: slog.New(slog.NewJSONHandler(app.Err, nil)), Now: app.now, Version: app.Version,
				Status: func(ctx context.Context, at time.Time) (any, error) {
					return Load(ctx, st, p.Lasting("fresh_for.checks"), at)
				},
			}
			return s.Run(cmd.Context(), listen)
		},
	}
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "which profile's settings to use, if the settings file has more than one")
	cmd.Flags().StringVar(&listen, "listen", ":8080", "the address to serve on")
	cmd.Flags().StringVar(&data, "data", "", "the folder for its database and downloads (default ~/.local/state/smm/server)")
	cmd.Flags().StringVar(&every, "every", "1h", "how long between runs")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "a file with the token that the API asks for. Without it the API is off")
	return cmd
}

// readToken reads the API's token. A short one could be guessed.
func readToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if len(token) < 32 {
		return "", errors.New("--token-file: the token has to be at least 32 characters, such as from: openssl rand -hex 32")
	}
	return token, nil
}
