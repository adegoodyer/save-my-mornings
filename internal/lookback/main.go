// Command lookback checks smm against answers that are known by now, for docs/measurements.md.
//
//	lookback missed <inventory.json> <names.json> <another scanner's findings.json>
//	lookback live <folder of smm's database> [another scanner's findings.json]
//	lookback judge [-dry] <inventory.json> <names.json> <folder of cvelistV5's daily change sets>
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "lookback:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	usage := errors.New("usage: lookback live <folder> [findings.json] | lookback missed|judge [-dry] <inventory.json> <names.json> <findings.json | folder>")
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	web := investigate.NewWeb(filepath.Join(cache, "smm", "web"), 24*time.Hour)
	if len(args) >= 2 && len(args) <= 3 && args[0] == "live" {
		var findings []finding
		if len(args) == 3 {
			if err := load(args[2], &findings); err != nil {
				return err
			}
		}
		return live(ctx, web, args[1], findings, time.Now())
	}
	if len(args) < 4 {
		return usage
	}
	dry := args[1] == "-dry"
	if dry {
		args = slices.Delete(args, 1, 2)
	}
	if len(args) != 4 {
		return usage
	}
	var systems []collect.Inventory
	book := match.Book{}
	if err := errors.Join(load(args[1], &systems), load(args[2], &book)); err != nil {
		return err
	}
	switch args[0] {
	case "missed":
		var findings []finding
		if err := load(args[3], &findings); err != nil {
			return err
		}
		return missed(ctx, web, systems, book, findings)
	case "judge":
		return judge(ctx, web, systems, book, args[3], dry)
	}
	return usage
}

func load(file string, into any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

// finding is one that another scanner made on the same systems.
type finding struct{ OS, Type, CVE, Pkg, Ver string }

// missed looks for each of another scanner's findings among what smm matches.
func missed(ctx context.Context, web *investigate.Web, systems []collect.Inventory, book match.Book, findings []finding) error {
	ix := match.NewIndex(systems, book)
	installed := map[string]collect.Package{}
	for _, s := range systems {
		for _, p := range s.Packages {
			installed[p.Type+" "+p.Name+" "+p.Version] = p
		}
	}
	byCVE := map[string][]finding{}
	for _, f := range findings {
		if strings.HasPrefix(f.CVE, "CVE-") {
			byCVE[f.CVE] = append(byCVE[f.CVE], f)
		}
	}

	lists, err := web.Sources(ctx)
	if err != nil {
		return err
	}
	b := investigate.Builder{Web: web}
	type result struct {
		id, outcome string
		packages    []string
		record      cve.Record
	}
	var results []result
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16)
	for id, fs := range byCVE {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			res := result{id: id, outcome: "matched"}
			defer func() { mu.Lock(); results = append(results, res); mu.Unlock() }()
			r, err := web.Record(ctx, id)
			res.record = r
			switch {
			case err != nil && r.CVEMetadata.State == "REJECTED":
				res.outcome = "withdrawn since"
				return
			case err != nil:
				res.outcome = "no record: " + err.Error()
				return
			case match.IsKernel(r):
				res.outcome = "Linux kernel"
				return
			}
			hits := ix.Match(r)
			libraries, err := b.Libraries(ctx, r)
			if err != nil {
				res.outcome = "no advisory: " + err.Error()
				return
			}
			listed := ix.Listed(lists[id], libraries)
			for _, f := range fs {
				p, ok := installed[f.Type+" "+f.Pkg+" "+f.Ver]
				if !ok {
					p = collect.Package{Name: f.Pkg, Type: f.Type}
				}
				got, open := false, false
				for _, h := range hits {
					if h.Package.Type == p.Type && source(*h.Package) == source(p) {
						got, open = true, open || !h.Fixed
					}
				}
				late := slices.ContainsFunc(listed, func(h match.Hit) bool { return h.Package.Type == p.Type && source(*h.Package) == source(p) })
				what := f.Type + " " + cmp.Or(p.Source, p.Name) + " " + f.Ver
				switch {
				case !got && late:
					if res.outcome == "matched" {
						res.outcome = "found on a list"
					}
				case !got:
					res.outcome, res.packages = "missed", append(res.packages, what)
				case !open:
					if res.outcome == "matched" {
						res.outcome = "dropped as fixed"
					}
					res.packages = append(res.packages, what)
				}
			}
		})
	}
	wg.Wait()
	slices.SortFunc(results, func(a, b result) int { return strings.Compare(a.id, b.id) })
	count := map[string]int{}
	for _, r := range results {
		count[r.outcome]++
		if r.outcome != "missed" && r.outcome != "dropped as fixed" {
			continue
		}
		slices.Sort(r.packages)
		var named []string
		for _, a := range r.record.Containers.CNA.Affected[:min(3, len(r.record.Containers.CNA.Affected))] {
			named = append(named, strings.Trim(a.Vendor+" | "+a.Product+" | "+a.PackageName, " |"))
		}
		fmt.Printf("%-16s %-16s %s <- %q\n", r.outcome, r.id, strings.Join(slices.Compact(r.packages), ", "), named)
	}
	for _, o := range slices.Sorted(maps.Keys(count)) {
		fmt.Printf("%5d %s\n", count[o], o)
	}
	return nil
}

func source(p collect.Package) string { return cmp.Or(p.Source, p.Name) }
