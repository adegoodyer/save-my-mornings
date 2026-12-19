// Command smm finds out whether new exploits affect what you run.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/adegoodyer/save-my-mornings/internal/cli"
)

// version is set when a release is built.
var version = ""

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second Ctrl-C quits at once

	if version == "" {
		version = "dev"
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
	}
	return cli.Run(ctx, &cli.App{Out: os.Stdout, Err: os.Stderr, Version: version}, os.Args[1:])
}
