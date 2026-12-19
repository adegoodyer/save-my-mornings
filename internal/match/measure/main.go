// Command measure counts how many real CVEs name something that runs, for docs/measurements.md.
//
//	measure [-learn] <inventory.json> <names.json> <folder of cvelistV5's daily change sets>
package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

func main() {
	learn := flag.Bool("learn", false, "ask Claude for names that aren't known yet")
	from := flag.String("assess-from", "", "assess every match from this day on, such as 2026-12-12, to see how many alerts they'd give")
	files := flag.Bool("case-files", false, "give the assessor a case file on each, not only the CVE record")
	research := flag.Bool("research", false, "with -case-files, also search the web about those that would alert, then assess them again")
	list := flag.String("list", "", "file for every match, as JSON")
	flag.Parse()
	if err := run(*learn, *files, *research, *from, *list, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "measure:", err)
		os.Exit(1)
	}
}

type found struct {
	Day, CVE string
	Title    string
	Products []string
	Open     []string // packages not past every fix
	Fixed    int
	Systems  int
}

func run(learn, files, research bool, from, list string, args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("needs an inventory, a file of names and a folder")
	}
	var systems []collect.Inventory
	if err := load(args[0], &systems); err != nil {
		return err
	}
	book := match.Book{}
	if err := load(args[1], &book); err != nil && !os.IsNotExist(err) {
		return err
	}
	if unknown := book.Unknown(systems); len(unknown) > 0 {
		fmt.Printf("%d packages have no other names yet\n", len(unknown))
		if learn {
			err := book.Learn(context.Background(), claude.Code{}, unknown, 40, 8)
			b, jsonErr := json.MarshalIndent(book, "", " ")
			if jsonErr != nil {
				return jsonErr
			}
			if err := os.WriteFile(args[1], b, 0o600); err != nil {
				return err
			}
			if err != nil {
				return err
			}
			fmt.Printf("learned: %d left\n", len(book.Unknown(systems)))
		}
	}
	ix := match.NewIndex(systems, book)
	days, err := filepath.Glob(filepath.Join(args[2], "*.zip"))
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	perDay, openPerDay := map[string]int{}, map[string]int{}
	var all []found
	var picks []picked
	total, kernel := 0, 0
	kernels := map[int]*match.Kernel{}
	for _, f := range days {
		day := strings.TrimSuffix(filepath.Base(f), ".zip")
		err := records(f, func(r cve.Record) {
			id := r.CVEMetadata.CVEID
			if seen[id] || !strings.HasPrefix(r.CVEMetadata.DatePublished, day) {
				return
			}
			seen[id] = true
			total++
			if match.IsKernel(r) {
				kernel++
				for i, s := range systems {
					if s.Kernel != nil {
						if kernels[i] == nil {
							kernels[i] = &match.Kernel{}
						}
						kernels[i].Add(r, *s.Kernel)
					}
				}
				return
			}
			hits := ix.Match(r)
			if len(hits) == 0 {
				return
			}
			x := found{Day: day, CVE: id, Title: r.Containers.CNA.Title}
			for _, a := range r.Containers.CNA.Affected[:min(3, len(r.Containers.CNA.Affected))] {
				x.Products = append(x.Products, a.Vendor+" | "+a.Product)
			}
			open, where := map[string]bool{}, map[int]bool{}
			pick := pickOne(r, hits, systems)
			for _, h := range hits {
				if h.Fixed {
					x.Fixed++
					continue
				}
				open[h.Package.Type+" "+h.Package.Name+" "+h.Package.Version] = true
				where[h.System] = true
			}
			x.Open, x.Systems = slices.Sorted(maps.Keys(open)), len(where)
			perDay[day]++
			if len(open) > 0 {
				openPerDay[day]++
				if from != "" && day >= from {
					pick.day, pick.software = day, software(hits)
					picks = append(picks, pick)
				}
			}
			all = append(all, x)
		})
		if err != nil {
			return err
		}
	}
	n := len(days)
	sum := func(m map[string]int) (s int) {
		for _, v := range m {
			s += v
		}
		return s
	}
	fmt.Printf("%d CVEs in %d days, %d of them the Linux kernel's\n", total, n, kernel)
	fmt.Printf("name something that runs: %d, %.1f a day\n", sum(perDay), float64(sum(perDay))/float64(n))
	fmt.Printf("not past every fix:       %d, %.1f a day\n", sum(openPerDay), float64(sum(openPerDay))/float64(n))
	for _, i := range slices.Sorted(maps.Keys(kernels)) {
		k := kernels[i]
		fmt.Printf("kernel %s: %d open (%d with no fix in its series), %d fixed, %d for hardware that isn't there. %s has every fix known for it\n",
			k.Version, len(k.Open), k.NoFix, k.Fixed, k.Unused, k.Newest)
	}
	if len(picks) > 0 {
		assessAll(picks, files, research)
	}
	if list == "" {
		return nil
	}
	b, err := json.MarshalIndent(all, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(list, b, 0o600)
}

func load(file string, into any) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// records calls use for each published record in a change set.
func records(file string, use func(cve.Record)) error {
	z, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer func() { _ = z.Close() }()
	for _, f := range z.File {
		if !strings.HasPrefix(filepath.Base(f.Name), "CVE-") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
		if r, err := cve.Parse(b); err == nil {
			use(r)
		}
	}
	return nil
}

// picked is one CVE with the facts about one system it names.
type picked struct {
	day, software, system, os string
	packages                  []collect.Package
	req                       assess.Request
}

// pickOne takes the system that's easiest to reach, as that's the one that would be urgent.
func pickOne(r cve.Record, hits []match.Hit, systems []collect.Inventory) picked {
	best, score := -1, -1
	packages := map[int]map[*collect.Package]bool{}
	for _, h := range hits {
		if h.Fixed {
			continue
		}
		if packages[h.System] == nil {
			packages[h.System] = map[*collect.Package]bool{}
		}
		packages[h.System][h.Package] = true
		s := 0
		for _, f := range systems[h.System].Context {
			if f.Kind == "exposure" && (strings.Contains(f.Text, "routes into") || strings.Contains(f.Text, "LoadBalancer") || strings.Contains(f.Text, "listens on")) {
				s++
			}
		}
		if s > score {
			best, score = h.System, s
		}
	}
	if best < 0 {
		return picked{}
	}
	var found []collect.Package
	for p := range packages[best] {
		found = append(found, *p)
	}
	return picked{system: systems[best].Name, os: systems[best].OS, packages: found, req: assess.Request{
		CVE:       r.CVEMetadata.CVEID,
		Documents: []assess.Document{{ID: "cve-record", Trust: assess.Vendor, Text: r.Summary()}},
		Facts:     systems[best].Facts(func(p collect.Package) bool { return packages[best][find(systems[best].Packages, p)] }),
	}}
}

func find(all []collect.Package, p collect.Package) *collect.Package {
	for i := range all {
		if all[i].Type == p.Type && all[i].Name == p.Name && all[i].Version == p.Version {
			return &all[i]
		}
	}
	return nil
}

// software names what would be upgraded: a source package, not each part of it.
func software(hits []match.Hit) string {
	var names []string
	for _, h := range hits {
		if !h.Fixed {
			names = append(names, strings.SplitN(match.Key(*h.Package), " ", 2)[1])
		}
	}
	slices.Sort(names)
	return names[0]
}

// assessAll counts the alerts that these matches would give: one for each piece of software
// that's urgent on a day, then one a morning for whatever else is new.
func assessAll(picks []picked, files, research bool) {
	b := investigate.Builder{Search: claude.Code{Search: true}, Read: claude.Code{}}
	if cache, err := os.UserCacheDir(); err == nil {
		b.Web = investigate.NewWeb(filepath.Join(cache, "smm", "web"), 24*time.Hour)
	}
	settled, missing, gaps := 0, 0, map[string]int{}
	verdicts := map[assess.Verdict]int{}
	urgent, soon := map[string]bool{}, map[string]bool{}
	count := map[assess.Urgency]int{}
	days := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	failed := 0
	for _, p := range picks {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			var c investigate.CaseFile
			var a assess.Assessment
			var err error
			done := false
			if files {
				if c, err = b.Build(context.Background(), p.req.CVE); err == nil {
					a, done = c.Settle(p.os, p.packages)
					p.req.Documents = c.Documents(p.os, p.packages)
				}
			}
			if err == nil && !done {
				a, err = assess.Assess(context.Background(), claude.Code{}, p.req)
			}
			before := a
			again := err == nil && research && slices.Contains([]assess.Urgency{assess.Urgent, assess.Soon}, a.Urgency(c.Exploit))
			was := c.Exploit
			if again {
				if err = b.Research(context.Background(), &c); err == nil {
					p.req.Documents = c.Documents(p.os, p.packages)
					a, err = assess.Assess(context.Background(), claude.Code{}, p.req)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil && again {
				fmt.Printf("searched %s: %s %s exploit %s -> %s %s exploit %s\n", p.req.CVE, before.Verdict, before.Urgency(was), was, a.Verdict, a.Urgency(c.Exploit), c.Exploit)
			}
			if err != nil {
				failed++
				return
			}
			if done {
				settled++
			}
			for _, g := range c.Gaps {
				what, _, _ := strings.Cut(g, " couldn't")
				gaps[what]++
			}
			u := a.Urgency(c.Exploit)
			verdicts[a.Verdict]++
			if a.PartMissing {
				missing++
			}
			count[u]++
			days[p.day] = true
			switch u {
			case assess.Urgent:
				urgent[p.day+" "+p.software] = true
			case assess.Soon:
				soon[p.day] = true
			}
			fmt.Printf("%s %-12s %-6s %-10s %s %s on %s: %s\n", p.day, a.Verdict, u, a.Gains, p.req.CVE, p.software, p.system, a.Reason)
		})
	}
	wg.Wait()
	fmt.Printf("\n%d settled without Claude, %d without the part that has the fault, gaps: %v", settled, missing, gaps)
	fmt.Printf("\n%d assessed over %d days, %d failed: %v\n", len(picks)-failed, len(days), failed, verdicts)
	fmt.Printf("urgent %d, soon %d, later %d, nothing to do %d\n", count[assess.Urgent], count[assess.Soon], count[assess.Later], count[assess.Fine])
	fmt.Printf("messages: %d urgent (one for each software and day) and %d in the morning\n", len(urgent), len(soon))
}
