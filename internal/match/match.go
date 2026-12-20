// Package match finds which vulnerabilities name something that runs. It's done in code, for
// every new CVE, so nothing about them is sent anywhere.
package match

import (
	"cmp"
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
	byRepo   map[string][]entry // Go modules by their GitHub repo
	bySource map[string][]entry // a distribution's packages by source package
	byLib    map[string][]entry // libraries by kind and exact name
	byName   map[string][]entry // by the name, squashed
	partOf   map[string][]entry // by a larger product's name
	byOwn    map[string][]entry // programs and images by the names that a list of projects uses
	byMain   map[string][]entry // Go programs by their GitHub project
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
var libraries = []string{"cargo", "composer", "gem", "go-module", "golang", "java-archive", "maven", "npm", "nuget", "dotnet", "php-composer", "pypi", "python", "rust-crate"}

// NewIndex indexes what runs on the systems. The book has the other names.
func NewIndex(systems []collect.Inventory, book Book) *Index {
	ix := &Index{byName: map[string][]entry{}, partOf: map[string][]entry{}, byRepo: map[string][]entry{}, bySource: map[string][]entry{}, byLib: map[string][]entry{},
		byOwn: map[string][]entry{}, byMain: map[string][]entry{}}
	for s := range systems {
		image := Image(systems[s])
		for p := range systems[s].Packages {
			pkg := &systems[s].Packages[p]
			other := book[Key(*pkg)]
			e := entry{s, pkg, slices.Contains(libraries, pkg.Type) && !dotnet.MatchString(pkg.Name), map[string]bool{}}
			switch {
			case pkg.Type == "deb" || pkg.Type == "rpm" || pkg.Type == "apk":
				k := strings.ToLower(cmp.Or(pkg.Source, pkg.Name))
				ix.bySource[k] = append(ix.bySource[k], e)
			case slices.Contains(libraries, pkg.Type): // .NET's runtime too, as advisories list it
				k := libraryKey(pkg.Type, pkg.Name)
				ix.byLib[k] = append(ix.byLib[k], e)
			}
			for _, n := range Own(*pkg) {
				ix.byOwn[n] = append(ix.byOwn[n], e)
			}
			if repo := strings.ToLower(MainRepo(*pkg, image)); repo != "" {
				ix.byMain[repo] = append(ix.byMain[repo], e)
			}
			if p := strings.Split(pkg.Name, "/"); len(p) >= 3 && p[0] == "github.com" {
				k := squash(p[1] + "/" + p[2])
				ix.byRepo[k] = append(ix.byRepo[k], e)
			}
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
	names := append([]string{p.Name}, wellKnown[strings.ToLower(p.Name)]...)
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
	case "nuget", "dotnet":
		// records call the runtime ".NET 10.0 installed on Linux"
		if m := dotnet.FindStringSubmatch(p.Name); m != nil {
			if v := strings.SplitN(p.Version, ".", 3); len(v) == 3 {
				names = append(names, ".NET "+v[0]+"."+v[1])
				if m[1] == "AspNetCore" {
					names = append(names, "ASP.NET Core "+v[0]+"."+v[1])
				}
			}
		}
	case "deb", "rpm", "apk":
		// libhttp-message-perl and perl-HTTP-Message are HTTP::Message
		if m := perlModule.FindStringSubmatch(p.Name); m != nil {
			names = append(names, m[1]+m[2])
		}
		// Debian's glib2.0 is glib2 to Red Hat
		for _, n := range names {
			if short, ok := strings.CutSuffix(n, ".0"); ok {
				names = append(names, short)
			}
		}
	case "npm", "composer", "php-composer":
		if strings.Contains(p.Name, "/") {
			names = append(names, strings.TrimPrefix(p.Name, "@"))
		}
	case "maven", "java-archive":
		artifact := path.Base(strings.ReplaceAll(p.Name, ":", "/"))
		names = append(names, artifact)
		for _, jar := range jars {
			if strings.HasPrefix(artifact, jar.prefix) {
				names = append(names, jar.products...)
				break
			}
		}
	}
	return names
}

// jars are products that come as a folder of them, such as tomcat-coyote.jar. The longest
// prefix goes first: Spring Security isn't the Spring Framework.
var jars = []struct {
	prefix   string
	products []string
}{
	{"spring-security-", []string{"Spring Security"}}, {"spring-boot", []string{"Spring Boot"}}, {"spring-", []string{"Spring Framework", "Spring"}},
	{"tomcat-", []string{"Apache Tomcat"}}, {"jetty-", []string{"Eclipse Jetty", "Jetty", "jetty.project"}}, {"netty-", []string{"Netty"}}, {"log4j-", []string{"Apache Log4j", "Apache Log4j2"}},
	{"jenkins-core", []string{"Jenkins"}}, {"bcprov", []string{"Bouncy Castle", "BC-JAVA", "bc-java"}}, {"bcpkix", []string{"Bouncy Castle", "BC-JAVA", "bc-java"}},
	{"sshd-", []string{"Apache MINA SSHD"}}, {"jackson-", []string{"jackson-databind"}},
}

var edition = regexp.MustCompile(`(?i)\s+(oss|open source( \w+)*|community( edition)?|enterprise( edition)?|ce|ee|server)$`)

var perlModule = regexp.MustCompile(`^(?:lib(.+)-perl|perl-(.+))$`)

var dotnet = regexp.MustCompile(`^Microsoft\.(NETCore|AspNetCore)\.App\.Runtime\.`)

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
		// "perl" is only Perl when no vendor claims the word or one named after it does
		own := exact && squash(a.Product) == k && (unnamed(a.Vendor) || strings.HasPrefix(squash(a.Vendor), k))
		general := generic[k] && !own
		if k == "" || done[k] || vendor[k] && squash(a.Product) != k || general || !exact && len(k) < 4 {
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
	// vim/vim and pypa/setuptools are repos
	if owner, repo, ok := strings.Cut(a.Product, "/"); ok && !strings.Contains(repo, "/") && !strings.Contains(owner, ".") {
		for _, e := range ix.byName[squash(repo)] {
			// symfony/mime isn't npm's mime
			if !e.library && !generic[squash(repo)] && !strings.HasPrefix(owner, "@") {
				found = append(found, e)
			}
		}
	}
	// systemd's systemd-oomd is in systemd
	if v := squash(a.Vendor); len(v) > 3 && strings.HasPrefix(strings.ToLower(a.Product), strings.ToLower(a.Vendor)+"-") {
		delete(vendor, v)
		add(a.Vendor, false)
	}
	// Grafana OSS and Grafana Enterprise are Grafana, but Oracle Database isn't Oracle
	if v := edition.ReplaceAllString(a.Product, ""); v != a.Product && squash(v) == squash(a.Vendor) {
		delete(vendor, squash(v))
		add(v, true)
	}
	if unnamed(a.PackageName) {
		// a repo's name stands for every module in it
		found = append(found, ix.byRepo[squash(a.Vendor+"/"+a.Product)]...)
		for _, e := range ix.repoNamed(a) {
			if !slices.ContainsFunc(found, func(f entry) bool { return f.pkg == e.pkg }) {
				found = append(found, e)
			}
		}
	}
	if _, artifact, ok := strings.Cut(a.PackageName, ":"); ok {
		add(artifact, true) // org.apache.commons:commons-compress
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
	if unnamed(whole[0]) {
		for _, phrase := range described(r.Description()) {
			add(phrase, false)
			if k := squash(phrase); len(wellKnown[k]) > 0 && generic[k] && !done[k] { // "Python 3.11" is about Python
				done[k] = true
				for _, e := range ix.byName[k] {
					if !e.library {
						found = append(found, e)
					}
				}
			}
		}
		found = append(found, ix.describedLibraries(r.Description())...)
		for _, l := range r.Containers.CNA.References {
			if p := strings.Split(strings.TrimPrefix(l.URL, "https://github.com/"), "/"); p[0] != l.URL && len(p) >= 2 {
				found = append(found, ix.byRepo[squash(p[0]+"/"+p[1])]...)
			}
		}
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
	// Crypt::JWT is one name. It isn't about crypt
	words := strings.FieldsFunc(strings.ReplaceAll(s, "::", "_"), func(r rune) bool {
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
