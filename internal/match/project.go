package match

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// Project is one on GitHub whose advisories are followed.
type Project struct {
	Repo  string   // owner/name
	Names []string // what it's called here, such as an image's name
}

// Own gives the names that software goes by in a list of projects: a program's or an
// image's with and without its registry. Libraries have none, as they're found by their own.
func Own(p collect.Package) []string {
	if slices.Contains(libraries, p.Type) || p.Type == "kernel" {
		return nil
	}
	var out []string
	for _, n := range []string{short(p.Ref), p.Name, p.Source} {
		if n = strings.ToLower(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// short leaves out what Docker Hub's names may or may not have.
func short(ref string) string {
	return strings.TrimPrefix(strings.TrimPrefix(ref, "docker.io/"), "library/")
}

// MainRepo gives the GitHub project of a Go program that a package list names among its
// libraries. Otherwise it's empty. Only the program's own module has no version or has changes that
// weren't committed. With a version, it has to be the image's and the names have to be alike:
// some library always has the same number.
func MainRepo(p, image collect.Package) string {
	parts := strings.Split(p.Name, "/")
	if p.Type != "golang" && p.Type != "go-module" || len(parts) < 3 || parts[0] != "github.com" {
		return ""
	}
	repo := parts[1] + "/" + parts[2]
	if p.Version == "" || p.Version == "(devel)" || strings.HasSuffix(p.Version, "+dirty") {
		return repo
	}
	have, ok := numbers(p.Version)
	tag, tagged := numbers(image.Version)
	if ok && tagged && compare(have, tag) == 0 && Alike(image.Name, repo) {
		return repo
	}
	return ""
}

// Alike reports whether a program's name is like a project's: harbor-core and goharbor/harbor.
func Alike(program, repo string) bool {
	_, name, _ := strings.Cut(repo, "/")
	a, b := squash(program), squash(name)
	return len(b) > 2 && strings.Contains(a, b) || len(a) > 2 && strings.Contains(b, a)
}

// Image gives the image that a system is, if it's one.
func Image(i collect.Inventory) collect.Package {
	for _, p := range i.Packages {
		if p.Type == "container image" {
			return p
		}
	}
	return collect.Package{}
}

// Follow gives what an advisory by a project is about here.
func (ix *Index) Follow(p Project, advisory cve.Record) []Hit {
	var hits []Hit
	seen := map[*collect.Package]bool{}
	versions := map[int]bool{} // systems that say which version they are, with whether it has the fix
	add := func(entries []entry) {
		for _, e := range entries {
			if seen[e.pkg] {
				continue
			}
			seen[e.pkg] = true
			h := Hit{e.system, e.pkg, pastAdvisory(e.pkg.Version, advisory.Containers.CNA.Affected)}
			if _, ok := numbers(e.pkg.Version); ok {
				fixed, before := versions[e.system]
				versions[e.system] = h.Fixed && (fixed || !before)
			}
			hits = append(hits, h)
		}
	}
	for _, n := range p.Names {
		add(ix.byOwn[strings.ToLower(short(n))])
	}
	add(ix.byMain[strings.ToLower(p.Repo)])
	// The program's own module is the best witness there is. An image may be numbered in
	// another way, by its date or by whoever packaged it
	known := map[int]bool{}
	for _, e := range ix.byMain[strings.ToLower(p.Repo)] {
		if _, ok := numbers(e.pkg.Version); ok && !commit.MatchString(e.pkg.Version) {
			fixed, before := known[e.system]
			known[e.system] = pastOwn(e.pkg.Version, advisory.Containers.CNA.Affected) && (fixed || !before)
		}
	}
	for i, h := range hits {
		if fixed, ok := known[h.System]; ok {
			hits[i].Fixed = fixed
		} else if _, ok := numbers(h.Package.Version); !ok { // Harbor's program doesn't say, but its image does
			hits[i].Fixed = versions[h.System]
		}
	}
	return hits
}

// Advised gives what a GitHub advisory is about here: any library that it
// names and the project's own program, if it's followed.
func (ix *Index) Advised(advisory cve.Record, projects []Project) []Hit {
	var hits []Hit
	for _, p := range projects {
		if strings.EqualFold(p.Repo, advisory.Repo()) {
			hits = append(hits, ix.Follow(p, advisory)...)
		}
	}
	for _, a := range advisory.Containers.CNA.Affected {
		for _, h := range ix.Listed(nil, []Library{{a.CollectionURL, a.Product}}) {
			if i := slices.IndexFunc(hits, func(o Hit) bool { return o.Package == h.Package }); i >= 0 {
				continue
			}
			h.Fixed = pastAdvisory(h.Package.Version, advisory.Containers.CNA.Affected)
			hits = append(hits, h)
		}
	}
	return hits
}

var goMajor = regexp.MustCompile(`/v(\d+)$`)

// pastAdvisory reports whether a version has every fix that applies to it. Argo CD's
// advisories list v2, which has no fix any more, beside v3.
func pastAdvisory(version string, affected []cve.Affected) bool {
	return pastAll(version, affected, PastEveryFix)
}

// pastOwn is the same for a version that's certainly the project's. Then 3.6.6 is past a fix
// in 2.5.0, as there's no doubt that they're numbers of the same thing.
func pastOwn(version string, affected []cve.Affected) bool {
	return pastAll(version, affected, func(version string, versions []cve.Version) bool {
		past, _ := pastFixes(version, versions)
		return past
	})
}

func pastAll(version string, affected []cve.Affected, past func(string, []cve.Version) bool) bool {
	have, ok := numbers(version)
	if !ok {
		return false
	}
	var same []cve.Affected
	for _, a := range affected {
		if m := goMajor.FindStringSubmatch(a.Product); m != nil && m[1] == strconv.Itoa(have[0]) {
			same = append(same, a)
		}
	}
	if len(same) == 0 {
		same = affected
	}
	return len(same) > 0 && !slices.ContainsFunc(same, func(a cve.Affected) bool {
		// "up to 2026.2.2 or 2025.12.4" doesn't say where it's fixed, but the list of fixes does
		var fixes []cve.Version
		for _, v := range a.Versions {
			if v.Status == "unaffected" {
				fixes = append(fixes, cve.Version{Version: "0", Status: "affected", LessThan: strings.TrimPrefix(v.Version, "v")})
			}
		}
		return !past(version, a.Versions) && !past(version, fixes)
	})
}

// Fixed reports whether a system runs the project's program in a version that has the fix for
// one of its advisories.
func (p Project) Fixed(advisory cve.Record, i collect.Inventory) bool {
	hits := NewIndex([]collect.Inventory{i}, nil).Follow(p, advisory)
	return len(hits) > 0 && !slices.ContainsFunc(hits, func(h Hit) bool { return !h.Fixed })
}

// Has reports whether a system runs the project's own program.
func (p Project) Has(i collect.Inventory) bool {
	image := Image(i)
	return slices.ContainsFunc(i.Packages, func(pkg collect.Package) bool {
		return strings.EqualFold(MainRepo(pkg, image), p.Repo) || slices.ContainsFunc(Own(pkg), func(own string) bool {
			return slices.ContainsFunc(p.Names, func(n string) bool { return strings.EqualFold(short(n), own) })
		})
	})
}
