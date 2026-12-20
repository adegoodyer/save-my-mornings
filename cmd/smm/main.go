// Command smm finds out whether new exploits affect what you run.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/adegoodyer/save-my-mornings/internal/cli"
	"github.com/adegoodyer/save-my-mornings/internal/doctor"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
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
	out := terminal(os.Stdout)
	return cli.Run(ctx, &cli.App{
		In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Version: version, Engine: triage.New, Outside: doctor.ThisMachine(),
		Colour: out && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb",
		Ask:    out && terminal(os.Stdin),
	}, os.Args[1:])
}

func terminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
