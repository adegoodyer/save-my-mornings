// Command show prints the case file for a CVE.
//
//	show [-research] <CVE number>...
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
)

func main() {
	research := flag.Bool("research", false, "also let Claude search the web, with your login")
	flag.Parse()
	if err := run(*research, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "show:", err)
		os.Exit(1)
	}
}

func run(research bool, ids []string) error {
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	b := investigate.Builder{
		Web:    investigate.NewWeb(filepath.Join(cache, "smm", "web"), 0),
		Search: claude.Code{Search: true}, Read: claude.Code{},
	}
	for _, id := range ids {
		c, err := b.Build(context.Background(), id)
		if err != nil {
			return err
		}
		if research {
			if err := b.Research(context.Background(), &c); err != nil {
				fmt.Fprintln(os.Stderr, "show:", err)
			}
		}
		print(c)
	}
	return nil
}

func print(c investigate.CaseFile) {
	fmt.Printf("%s\n\nExploit: %s\n", c.Record, c.Exploit)
	for _, s := range c.Signs {
		fmt.Printf("  %s: %s\n    %s, %s (%s) %s\n", s.Means, s.Text, s.From.Name, s.From.Date, s.From.Trust, s.From.URL)
	}
	fmt.Println("\nFixes:")
	for _, f := range c.Fixes {
		fmt.Printf("  %-13s %-28s %s %s %s\n", f.Release, f.Package, f.Status, f.Version, f.Note)
	}
	for _, i := range c.Items {
		fmt.Printf("\n%s from %s, %s (%s) %s\n%s\n", i.Kind, i.From.Name, i.From.Date, i.From.Trust, i.From.URL, i.Text)
	}
	if len(c.Gaps) > 0 {
		fmt.Println("\nGaps:")
		for _, g := range c.Gaps {
			fmt.Println("  " + g)
		}
	}
}
