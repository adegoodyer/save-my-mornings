// Package match finds which vulnerabilities name something that runs. It's done in code, for
// every new CVE, so nothing about them is sent anywhere.
package match

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// Index finds packages by any name a CVE record might use.
type Index struct {
	byName map[string][]entry // by the name, squashed
	partOf map[string][]entry // by a larger product's name
}

type entry struct {
	system  int
	pkg     *collect.Package
	library bool // known by one exact name in its registry, such as npm's
	names   map[string]bool
}

// Hit is one package that a record names.
type Hit struct {
	System  int // position in the systems the index was made from
	Package *collect.Package
	// Fixed means a version at or past every fix the record lists. It can be dropped.
	Fixed bool
}

// libraries are kinds with a registry of their own. CVE records use the registry's names.
var libraries = []string{"cargo", "composer", "gem", "go-module", "golang", "java-archive", "maven", "npm", "nuget", "php-composer", "pypi", "python", "rust-crate"}

// NewIndex indexes what runs on the systems. The book has the other names.
func NewIndex(systems []collect.Inventory, book Book) *Index {
	ix := &Index{byName: map[string][]entry{}, partOf: map[string][]entry{}}
	for s := range systems {
		for p := range systems[s].Packages {
			pkg := &systems[s].Packages[p]
			other := book[Key(*pkg)]
			e := entry{s, pkg, slices.Contains(libraries, pkg.Type), map[string]bool{}}
			for _, n := range append(ownNames(*pkg), other.Same...) {
				if k := squash(n); k != "" && !e.names[k] {
					e.names[k] = true
					ix.byName[k] = append(ix.byName[k], e)
				}
			}
			for _, n := range other.PartOf {
				if k := squash(n); k != "" && !e.names[k] {
					ix.partOf[k] = append(ix.partOf[k], e)
				}
			}
		}
	}
	return ix
}

// ownNames are the names a package already goes by.
func ownNames(p collect.Package) []string {
	names := []string{p.Name}
	if p.Source != "" {
		names = append(names, p.Source)
	}
	switch p.Type {
	case "golang", "go-module":
		// github.com/traefik/traefik/v3 is traefik/traefik and traefik
		parts := strings.Split(p.Name, "/")
		if last := parts[len(parts)-1]; len(parts) > 1 && len(last) > 1 && last[0] == 'v' && strings.Trim(last[1:], "0123456789") == "" {
			parts = parts[:len(parts)-1]
		}
		names = append(names, strings.Join(parts, "/"))
		if len(parts) == 3 { // the main module of a project, not a package inside one
			names = append(names, parts[1]+"/"+parts[2])
			// traefik/traefik is Traefik and thanos-io/thanos is Thanos, but urfave/cli isn't every CLI
			if strings.HasPrefix(squash(parts[1]), squash(parts[2])) {
				names = append(names, parts[2])
			}
		}
		if p.Name == "stdlib" {
			names = append(names, "Go standard library", "Go")
		}
	case "npm", "composer", "php-composer":
		if strings.Contains(p.Name, "/") {
			names = append(names, strings.TrimPrefix(p.Name, "@"))
		}
	case "maven", "java-archive":
		names = append(names, path.Base(strings.ReplaceAll(p.Name, ":", "/")))
	}
	return names
}

// generic words name no software by themselves when they're only part of a product's name.
var generic = set("agent api app apps auth base browser build builder cache client cloud common config connector console container " +
	"control controller cookie core dashboard data database desktop dev distribution docker driver editor engine enterprise express file files firmware framework " +
	"gateway go graph grid helper hub image index java json kit language lib library linux log logger login manager mail media mobile module " +
	"monitor monitoring net network node open operator os package pam parser path perl platform plugin portal process project proxy python query registry " +
	"router ruby runtime rust script sdk search security server service shell site software sql ssl standard storage studio suite sync " +
	"system template test text theme time token tool toolkit tools ui update util utils version video viewer web website widget windows worker xml")

// Match gives the packages that a record names. The Linux kernel isn't included: see Kernel.
func (ix *Index) Match(r cve.Record) []Hit {
	var hits []Hit
	seen := map[*collect.Package]int{}
	for _, a := range r.Containers.CNA.Affected {
		for _, e := range ix.named(a, r) {
			fixed := PastEveryFix(e.pkg.Version, a.Versions)
			if i, ok := seen[e.pkg]; ok {
				hits[i].Fixed = hits[i].Fixed && fixed // each product it might be has to be fixed
				continue
			}
			seen[e.pkg] = len(hits)
			hits = append(hits, Hit{e.system, e.pkg, fixed})
		}
	}
	return hits
}

func (ix *Index) named(a cve.Affected, r cve.Record) []entry {
	if strings.EqualFold(a.Vendor, "Go standard library") || strings.EqualFold(a.Vendor, "Go toolchain") {
		// the product is a package inside it, such as mime, which is also a library in npm
		return ix.byName[squash("Go standard library")]
	}
	if strings.HasPrefix(a.Vendor, "Red Hat") {
		// the product is a whole system, such as Red Hat Enterprise Linux 10. Only the package
		// says what's at fault
		return ix.byName[squash(a.PackageName)]
	}
	whole := []string{a.Product, a.PackageName, a.Vendor + " " + a.Product, a.Vendor + "/" + a.Product}
	if unnamed(a.Product) && unnamed(a.PackageName) {
		whole = []string{r.Containers.CNA.Title}
	}
	// a vendor isn't software, unless it's all there is: OpenSSL, by OpenSSL. Or it's a
	// module's path: golang.org/x/net
	vendor := map[string]bool{}
	if squash(a.Product) != squash(a.Vendor) && !strings.Contains(a.Vendor, "/") {
		vendor[squash(a.Vendor)] = true
		for _, w := range strings.Fields(a.Vendor) {
			vendor[squash(w)] = true
		}
	}

	var found []entry
	done := map[string]bool{}
	add := func(phrase string, exact bool) {
		k := squash(phrase)
		// a general word only counts with its vendor: JetBrains Hub, not Hub
		if k == "" || done[k] || vendor[k] && squash(a.Product) != k || generic[k] || !exact && len(k) < 4 {
			return
		}
		done[k] = true
		for _, e := range ix.byName[k] {
			// axios in npm isn't "Axios for WordPress"
			if exact || !e.library {
				found = append(found, e)
			}
		}
		for _, e := range ix.partOf[k] {
			if exact && mentions(r, e) {
				found = append(found, e)
			}
		}
	}
	for _, w := range whole {
		if !unnamed(w) {
			add(w, true)
		}
	}
	for _, p := range []string{a.PackageName, a.Product} {
		// Go's records name a package inside a module: golang.org/x/net/html is in golang.org/x/net
		for host, _, ok := strings.Cut(p, "/"); ok && strings.Contains(host, ".") && strings.Count(p, "/") > 1; {
			p = path.Dir(p)
			add(p, true)
		}
	}
	for _, m := range bracketed.FindAllStringSubmatch(a.Product, -1) {
		add(m[1], true) // gRPC Python (grpcio)
	}
	if addon.MatchString(a.Product) {
		return found // a plugin called "Spin Wheel" isn't about wheel
	}
	for _, phrase := range phrases(whole[0]) {
		add(phrase, false)
	}
	return found
}

// mentions reports whether a record's text names the package: a fault in Firefox's NSS is
// one in NSS.
func mentions(r cve.Record, e entry) bool {
	return slices.ContainsFunc(phrases(r.Containers.CNA.Title+" . "+r.Description()), func(p string) bool {
		k := squash(p)
		return len(k) > 2 && e.names[k] && !generic[k]
	})
}

var (
	bracketed = regexp.MustCompile(`\(([^()]+)\)`)
	// WordPress, Jenkins and others have thousands, named with everyday words
	addon = regexp.MustCompile(`(?i)\b(plugins?|themes?|extensions?|add-?ons?|wordpress|woocommerce|elementor|wp)\b|[–|]`)
)

func unnamed(s string) bool {
	return slices.Contains([]string{"", "n/a", "unknown", "unspecified"}, strings.ToLower(strings.TrimSpace(s)))
}

// phrases gives every run of up to four words: "Oracle Java SE" has "Java SE" in it.
func phrases(s string) []string {
	words := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("+#._-", r)
	})
	var out []string
	for i := range words {
		for j := i + 1; j <= min(i+4, len(words)); j++ {
			out = append(out, strings.Join(words[i:j], " "))
		}
	}
	return out
}

// squash makes "Argo CD", "argo-cd" and "argocd" the same.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '+' || r == '#' {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}
