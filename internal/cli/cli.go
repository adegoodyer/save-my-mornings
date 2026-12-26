// Package cli holds smm's commands.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/doctor"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// Exit codes. Scripts rely on them, so they don't change.
const (
	ExitOK     = 0 // nothing needs action
	ExitAction = 1 // something does
	ExitError  = 2 // couldn't do it
)

// App is what the commands need from outside, so tests can replace it.
type App struct {
	In       io.Reader
	Out, Err io.Writer
	Version  string
	Colour   bool             // the output is a terminal that shows it
	Ask      bool             // somebody is there to answer
	Now      func() time.Time // default time.Now
	Outside  doctor.Outside   // other programs and the web, for setting up
	Clusters collect.Clusters // for reading a setting with somebody's own access
	// Engine does the work for a profile. It tells say how it's getting on.
	Engine func(p config.Profile, say func(string, ...any)) (triage.Engine, error)
}

// Run runs one command line and returns its exit code.
func Run(ctx context.Context, app *App, args []string) int {
	root := newRoot(app)
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		var code exit
		if errors.As(err, &code) {
			return int(code)
		}
		fmt.Fprintf(app.Err, "smm: %v\n", err)
		return ExitError
	}
	return ExitOK
}

func newRoot(app *App) *cobra.Command {
	root := &cobra.Command{
		Use:   "smm",
		Short: "Automated exploit triage",
		Long: `smm finds out whether newly published exploits affect what you run: repositories,
container images, Linux servers and Kubernetes clusters.

In development. See what's planned at
https://github.com/adegoodyer/save-my-mornings/blob/master/docs/04-roadmap.md`,
		Version:       app.Version,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE:          func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	root.AddCommand(newStatus(app), newCheck(app), newExplain(app), newHistory(app), newSources(app), newMute(app), newUnmute(app), newConfig(app), newDoctor(app), newServer(app), newCollector(app), newLogin(app), newLogout(app), newUpload(app), newInstallClaude())
	root.CompletionOptions.HiddenDefaultCmd = true
	root.SetOut(app.Out)
	root.SetErr(app.Err)
	root.SetVersionTemplate("smm {{.Version}}\n")
	return root
}
