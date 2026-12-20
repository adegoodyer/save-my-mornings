package main

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// question is one CVE on one system, where the distribution's answer is known by now.
type question struct {
	record   cve.Record
	system   *collect.Inventory
	packages []*collect.Package
	ruling   investigate.Ruling
	dropped  bool // smm's own code took it for fixed, so Claude would never see it
}

// judge asks the assessor about old CVEs, with the record as first published, then compares
// its verdicts with what the distributions have said since.
func judge(ctx context.Context, web *investigate.Web, systems []collect.Inventory, book match.Book, folder string, dry bool) error {
	ix := match.NewIndex(systems, book)
	records, err := firstPublished(folder)
	if err != nil {
		return err
	}
	b := investigate.Builder{Web: web}
	var mu sync.Mutex
	var questions []question
	matched, unread := 0, 0
	each(records, 16, func(r cve.Record) {
		hits := ix.Match(r)
		if match.IsKernel(r) || len(hits) == 0 {
			return
		}
		c, err := b.Rulings(ctx, r.CVEMetadata.CVEID)
		mu.Lock()
		defer mu.Unlock()
		matched++
		if err != nil {
			unread++
			return
		}
		questions = append(questions, ask(c, r, hits, systems)...)
	})
	slices.SortFunc(questions, func(a, b question) int {
		return strings.Compare(a.record.CVEMetadata.CVEID+string(a.ruling), b.record.CVEMetadata.CVEID+string(b.ruling))
	})
	rulings := map[string]int{}
	for _, q := range questions {
		k := string(q.ruling)
		if q.dropped {
			k += ", dropped by code"
		}
		rulings[k]++
	}
	fmt.Printf("%d CVEs, %d matched, %d couldn't be read. Rulings to check: %v\n", len(records), matched, unread, rulings)
	if dry {
		return nil
	}

	count := map[string]int{}
	each(questions, 8, func(q question) {
		verdict, reason, quiet := assess.NotAffected, "dropped by code, as past every fix in the record", false
		if !q.dropped {
			a, err := assess.Assess(ctx, claude.Code{}, assess.Request{
				CVE:       q.record.CVEMetadata.CVEID,
				Documents: []assess.Document{{ID: "cve-record", Trust: assess.Vendor, Text: q.record.Summary()}},
				Facts: q.system.Facts(func(p collect.Package) bool {
					return slices.ContainsFunc(q.packages, func(o *collect.Package) bool { return same(*o, p) })
				}),
			})
			if err != nil {
				mu.Lock()
				defer mu.Unlock()
				count["failed"]++
				return
			}
			verdict, reason, quiet = a.Verdict, a.Reason, a.Unlikely
		}
		result := score(q.ruling, verdict)
		mu.Lock()
		defer mu.Unlock()
		count[result]++
		if quiet {
			count["(part missing, "+string(q.ruling)+")"]++
		}
		fmt.Printf("%-28s %-26s %-12s %s %s %s on %s: %s\n", result, q.ruling, verdict, q.record.CVEMetadata.CVEID, q.packages[0].Name, q.packages[0].Version, q.system.Name, reason)
	})
	for _, k := range slices.Sorted(maps.Keys(count)) {
		fmt.Printf("%5d %s\n", count[k], k)
	}
	return nil
}

func score(r investigate.Ruling, v assess.Verdict) string {
	cleared := v == assess.NotAffected || v == assess.Unrelated
	switch {
	case v == assess.NotSure:
		return "inconclusive"
	case r == investigate.RuledAffected && cleared:
		return "FALSE ALL-CLEAR"
	case r == investigate.RuledAffected, cleared:
		return "right"
	case r == investigate.RuledFixed:
		return "fixed by the distribution" // the record can't say so. The case file does
	}
	return "false alarm"
}

// ask picks at most one system for each kind of ruling, so that 40 copies of one image don't
// count 40 times.
func ask(c investigate.CaseFile, r cve.Record, hits []match.Hit, systems []collect.Inventory) []question {
	bySystem := map[int][]match.Hit{}
	for _, h := range hits {
		bySystem[h.System] = append(bySystem[h.System], h)
	}
	best := map[investigate.Ruling]question{}
	for _, s := range slices.Sorted(maps.Keys(bySystem)) {
		q := question{record: r, system: &systems[s], dropped: true}
		rulings := map[investigate.Ruling]bool{}
		for _, h := range bySystem[s] {
			rulings[c.Ruling(systems[s].OS, *h.Package)] = true
			if !h.Fixed {
				q.dropped = false
				q.packages = append(q.packages, h.Package)
			}
		}
		if q.dropped {
			q.packages = []*collect.Package{bySystem[s][0].Package}
		}
		if len(rulings) != 1 || rulings[investigate.NoRuling] {
			continue // no ruling or more than one
		}
		for q.ruling = range rulings {
		}
		if _, have := best[q.ruling]; !have || q.dropped && !best[q.ruling].dropped {
			best[q.ruling] = q
		}
	}
	return slices.Collect(maps.Values(best))
}

func same(a, b collect.Package) bool {
	return a.Type == b.Type && a.Name == b.Name && a.Version == b.Version
}

// firstPublished gives each record as it was at the end of the day it was published.
func firstPublished(folder string) ([]cve.Record, error) {
	files, err := filepath.Glob(filepath.Join(folder, "*.zip"))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []cve.Record
	for _, f := range files {
		day := strings.TrimSuffix(filepath.Base(f), ".zip")
		z, err := zip.OpenReader(f)
		if err != nil {
			return nil, err
		}
		for _, e := range z.File {
			if !strings.HasPrefix(filepath.Base(e.Name), "CVE-") {
				continue
			}
			rc, err := e.Open()
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			r, err := cve.Parse(b)
			if err != nil || seen[r.CVEMetadata.CVEID] || !strings.HasPrefix(r.CVEMetadata.DatePublished, day) {
				continue
			}
			seen[r.CVEMetadata.CVEID] = true
			out = append(out, r)
		}
		_ = z.Close()
	}
	return out, nil
}

func each[T any](all []T, parallel int, do func(T)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for _, x := range all {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			do(x)
		})
	}
	wg.Wait()
}
