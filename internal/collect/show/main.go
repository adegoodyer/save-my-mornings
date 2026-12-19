// Command show prints the facts collected about an image, a repo, a machine or a cluster, for developers. With
// -case it also assesses them, using the documents of a replay case and your Claude login.
package main

import (
	"context"
	"encoding/json"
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
	modules := flag.String("modules", "", "kernel modules to check on a machine, separated by commas")
	cpu := flag.String("cpu", "", "CPU features to check on a machine, separated by commas")
	asJSON := flag.Bool("json", false, "print everything about all the targets given, as JSON")
	flag.Parse()
	if flag.NArg() == 0 || flag.NArg() > 1 && !*asJSON {
		fmt.Fprintln(os.Stderr, "usage: show [-names php-fpm,php-cli] [-modules tls] [-cpu avx512_vbmi] [-case testdata/replay/php2shell] <image | folder | local | ssh:host | k8s:context>")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *asJSON {
		if err := printJSON(ctx, flag.Args()); err != nil {
			fmt.Fprintln(os.Stderr, "show:", err)
			os.Exit(2)
		}
		return
	}
	if err := run(ctx, flag.Arg(0), *names, *modules, *cpu, *dir); err != nil {
		fmt.Fprintln(os.Stderr, "show:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, target, names, modules, cpu, dir string) error {
	if name, ok := strings.CutPrefix(target, "k8s:"); ok {
		c, err := collect.Clusters{}.Read(ctx, name)
		if err != nil {
			return err
		}
		return showCluster(ctx, c, names, dir)
	}
	inv, checks, err := read(ctx, target, modules, cpu)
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
	facts := inv.Facts(func(p collect.Package) bool { return p.Named(list(names)...) })
	if len(facts) > 0 {
		facts = append(facts, checks...)
	}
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
	return judge(ctx, target, dir, facts)
}

// showCluster prints the systems that have the packages.
func showCluster(ctx context.Context, c collect.Cluster, names, dir string) error {
	packages, listed := 0, 0
	for _, s := range c.Systems {
		packages += len(s.Packages)
		if len(s.Packages) > 0 {
			listed++
		}
	}
	fmt.Printf("%s: %d systems, %d with packages, %d packages\n", c.Name, len(c.Systems), listed, packages)
	for _, g := range c.Gaps {
		fmt.Printf("gap: %s\n", g)
	}
	if names == "" {
		return nil
	}
	for _, s := range c.Systems {
		facts := s.Facts(func(p collect.Package) bool { return p.Named(list(names)...) })
		if len(facts) == 0 {
			continue
		}
		fmt.Println(s.Name)
		for _, f := range facts {
			fmt.Printf("  %-10s %s\n", f.Kind, f.Text)
		}
		if dir != "" {
			if err := judge(ctx, s.Name, dir, facts); err != nil {
				return err
			}
		}
	}
	return nil
}

func judge(ctx context.Context, target, dir string, facts []assess.Fact) error {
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

func read(ctx context.Context, target, modules, cpu string) (collect.Inventory, []assess.Fact, error) {
	host, remote := strings.CutPrefix(target, "ssh:")
	if !remote && target != "local" {
		var syft collect.Syft
		collector := syft.Image
		if info, err := os.Stat(target); err == nil && info.IsDir() {
			collector = syft.Repo
		}
		inv, err := collector(ctx, target)
		return inv, nil, err
	}
	var m collect.Machine
	var err error
	if remote {
		m, err = collect.Machines{}.Remote(ctx, host)
	} else {
		m, err = collect.Machines{}.Local(ctx)
	}
	if err != nil {
		return collect.Inventory{}, nil, err
	}
	var checks []assess.Fact
	for _, n := range list(modules) {
		checks = append(checks, m.Module(n))
	}
	for _, n := range list(cpu) {
		checks = append(checks, m.CPUFeature(n))
	}
	return m.Inventory, checks, nil
}

func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' })
}

func printJSON(ctx context.Context, targets []string) error {
	var all []collect.Inventory
	for _, t := range targets {
		if name, ok := strings.CutPrefix(t, "k8s:"); ok {
			c, err := collect.Clusters{}.Read(ctx, name)
			if err != nil {
				return err
			}
			all = append(all, c.Systems...)
			continue
		}
		inv, _, err := read(ctx, t, "", "")
		if err != nil {
			return err
		}
		all = append(all, inv)
	}
	return json.NewEncoder(os.Stdout).Encode(all)
}
