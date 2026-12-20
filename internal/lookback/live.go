package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// said is one answer that smm gave by itself, with what was installed at the time.
type said struct {
	cve, system string
	at          time.Time
	verdict     assess.Verdict
	installed   triage.Installed
	how, reason string
	apart       string // code or inherited: counted by themselves
}

// live scores what daily checks said against what the distributions say now. Only what needs
// a person's eye is printed in full: the rest is counted.
func live(ctx context.Context, web *investigate.Web, dir string, findings []finding, now time.Time) error {
	if _, err := os.Stat(dir); err != nil {
		return err // opening it would make an empty one
	}
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	runs, err := st.Runs(ctx, 1000)
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		return fmt.Errorf("%s has no checks to score", dir)
	}
	reaches, err := st.Reaches(ctx)
	if err != nil {
		return err
	}
	answers, came, err := everything(ctx, st)
	if err != nil {
		return err
	}
	began := now
	for _, r := range reaches {
		if r.Began.Before(began) {
			began = r.Began
		}
	}
	covered(runs, began, now)

	b := investigate.Builder{Web: web}
	count := map[string]int{}
	var lines []string
	var mu sync.Mutex
	byCVE := map[string][]said{}
	for _, a := range answers {
		byCVE[a.cve] = append(byCVE[a.cve], a)
	}
	each(slices.Sorted(maps.Keys(byCVE)), 16, func(id string) {
		c, err := b.Rulings(ctx, id)
		mu.Lock()
		defer mu.Unlock()
		if err != nil || len(c.Gaps) > 0 {
			count["couldn't be looked up"]++
			return
		}
		for _, a := range distinct(byCVE[id]) {
			ruling := a.ruling(c)
			if ruling == investigate.NoRuling {
				count["no ruling yet"]++
				continue
			}
			result := score(ruling, a.verdict)
			count[result+a.apart]++
			if result != "right" && result != "inconclusive" {
				lines = append(lines, fmt.Sprintf("%-26s %s %s on %s, %s: %s, but the distribution says %s\n    %s", result, id, a.packages(), a.system, a.at.Format(time.DateOnly), a.how, ruling, a.reason))
			}
		}
	})
	missing, late := unseen(ctx, web, findings, byCVE, came, began)
	lines = append(lines, missing...)

	slices.Sort(lines)
	fmt.Println("\nTo look at by hand:")
	for _, l := range lines {
		fmt.Println(l)
	}
	if len(lines) == 0 {
		fmt.Println("nothing")
	}
	fmt.Println("\nVerdicts, one for each CVE, OS and version:")
	for _, k := range slices.Sorted(maps.Keys(count)) {
		fmt.Printf("%5d %s\n", count[k], k)
	}
	if findings != nil {
		fmt.Printf("%5d missed, which another scanner found\n", len(missing))
	}
	waits(came, late)
	return nil
}

// everything gives each verdict and each drop. It also says when each CVE was first seen.
func everything(ctx context.Context, st *store.Store) ([]said, map[string]store.CVE, error) {
	verdicts, err := st.Every(ctx)
	if err != nil {
		return nil, nil, err
	}
	drops, err := st.Drops(ctx)
	if err != nil {
		return nil, nil, err
	}
	cves, err := st.CVEs(ctx)
	if err != nil {
		return nil, nil, err
	}
	var out []said
	for _, v := range verdicts {
		var d triage.Verdict
		if err := json.Unmarshal(v.Detail, &d); err != nil {
			return nil, nil, err
		}
		how, apart := "smm said "+string(v.Verdict), ""
		switch {
		case d.Settled:
			how += ", by code"
			apart = " (by code)"
		case d.Like != "":
			how += ", like " + d.Like
			apart = " (inherited)"
		}
		out = append(out, said{v.CVE, v.System, v.At, v.Verdict, d.Installed, how, d.Reason, apart})
	}
	for _, d := range drops {
		var i triage.Installed
		if err := json.Unmarshal(d.Detail, &i); err != nil {
			return nil, nil, err
		}
		out = append(out, said{d.CVE, d.System, d.At, assess.NotAffected, i, "smm dropped it as fixed", "Its version is past every fix in the record.", " (dropped by code)"})
	}
	return out, cves, nil
}

// distinct leaves one answer for each OS and version, so that fifty copies of an image don't
// count fifty times. The first answer is the one that counts: that's what somebody acted on.
func distinct(all []said) []said {
	slices.SortStableFunc(all, func(a, b said) int { return a.at.Compare(b.at) })
	seen := map[string]bool{}
	var out []said
	for _, a := range all {
		k := investigate.Release(a.installed.OS) + a.packages()
		if len(a.installed.Packages) == 0 || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, a)
	}
	return out
}

func (a said) packages() string {
	var out []string
	for _, p := range a.installed.Packages {
		out = append(out, p.Name+" "+p.Version)
	}
	return strings.Join(out, ", ")
}

// ruling is only given when it's the same for every package.
func (a said) ruling(c investigate.CaseFile) investigate.Ruling {
	out := investigate.NoRuling
	for i, p := range a.installed.Packages {
		r := c.Ruling(a.installed.OS, collect.Package{Type: p.Type, Name: p.Name, Version: p.Version, Source: p.Source, SourceVersion: p.SourceVersion, Packager: p.Packager})
		if i > 0 && r != out {
			return investigate.NoRuling
		}
		out = r
	}
	return out
}

// unseen gives what another scanner found, from CVEs that came out since the first check, that
// smm never mentioned.
func unseen(ctx context.Context, web *investigate.Web, findings []finding, byCVE map[string][]said, came map[string]store.CVE, began time.Time) (lines []string, late int) {
	theirs := map[string][]string{}
	for _, f := range findings {
		if what := f.Pkg + " " + f.Ver; strings.HasPrefix(f.CVE, "CVE-") && len(byCVE[f.CVE]) == 0 && !slices.Contains(theirs[f.CVE], what) {
			theirs[f.CVE] = append(theirs[f.CVE], what)
		}
	}
	var mu sync.Mutex
	each(slices.Sorted(maps.Keys(theirs)), 16, func(id string) {
		r, err := web.Record(ctx, id)
		if err != nil || r.Published().Before(began) || match.IsKernel(r) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf("%-26s %s in %s: %s", "MISSED", id, strings.Join(theirs[id], ", "), r.Containers.CNA.Title))
	})
	for _, c := range came {
		if published, err := time.Parse(time.DateOnly, c.Published); err == nil && c.Found.Sub(published) > 48*time.Hour {
			late++
		}
	}
	return lines, late
}

func covered(runs []store.Run, began, now time.Time) {
	days, published, failed := map[string]bool{}, 0, 0
	for _, r := range runs {
		if r.Error != "" {
			failed++
			continue
		}
		days[r.Started.Format(time.DateOnly)] = true
		published += r.Published
	}
	first := runs[len(runs)-1].Started
	fmt.Printf("%d checks from %s to %s, %d failed. A check on %d of %d days\n", len(runs), first.Format(time.DateOnly), runs[0].Started.Format(time.DateOnly), failed, len(days), int(now.Sub(first).Hours()/24)+1)
	fmt.Printf("%d CVEs came out since %s\n", published, began.Format(time.DateOnly))
}

func waits(came map[string]store.CVE, late int) {
	if len(came) > 0 {
		fmt.Printf("%5d of %d CVEs were found more than two days after they came out\n", late, len(came))
	}
}
