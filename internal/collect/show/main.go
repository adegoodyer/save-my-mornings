// Command show prints the facts collected about an image or a repo, for developers. With
// -case it also assesses them, using the documents of a replay case and your Claude login.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/replay"
)

func main() {
	names := flag.String("names", "", "packages to show, separated by commas; empty for a count of each kind")
	dir := flag.String("case", "", "folder of a replay case to assess, such as testdata/replay/php2shell")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: show [-names php-fpm,php-cli] [-case testdata/replay/php2shell] <image | folder>")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, flag.Arg(0), *names, *dir); err != nil {
		fmt.Fprintln(os.Stderr, "show:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, target, names, dir string) error {
	var syft collect.Syft
	read := syft.Image
	if info, err := os.Stat(target); err == nil && info.IsDir() {
		read = syft.Repo
	}
	inv, err := read(ctx, target)
	if err != nil {
		return err
	}
	for _, g := range inv.Gaps {
		fmt.Printf("gap: %s\n", g)
	}
	if names == "" {
		kinds := map[string]int{}
		for _, p := range inv.Packages {
			kinds[p.Type]++
		}
		fmt.Printf("%s: %d packages %v\n", inv.Name, len(inv.Packages), kinds)
		return nil
	}
	facts := inv.Facts(func(p collect.Package) bool { return p.Named(strings.Split(names, ",")...) })
	fmt.Printf("%s\n", inv.Name)
	for _, f := range facts {
		fmt.Printf("  %-10s %s\n", f.Kind, f.Text)
	}
	if len(facts) == 0 {
		fmt.Println("  nothing by that name: dropped, not assessed")
		return nil
	}
	if dir == "" {
		return nil
	}
	c, err := replay.Load(os.DirFS(dir))
	if err != nil {
		return err
	}
	s := replay.System{Name: target}
	for _, f := range facts {
		s.Facts = append(s.Facts, replay.Fact(f))
	}
	req, err := c.Request(s, time.Now())
	if err != nil {
		return err
	}
	a, err := assess.Assess(ctx, claude.Code{}, req)
	if err != nil {
		return err
	}
	fmt.Printf("  => %s: %s\n", a.Verdict, a.Reason)
	if a.Overruled != "" {
		fmt.Printf("     said %s, overruled: %s\n", a.Claimed, a.Overruled)
	}
	if a.Verdict == assess.NotSure {
		fmt.Printf("     would check: %s\n", a.NextCheck)
	}
	return nil
}
