package match

import (
	"regexp"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

// affixes are what people add to a library's name to name its repo, for each registry.
var affixes = map[string]*regexp.Regexp{
	"npm":   regexp.MustCompile(`^(node|js)[-.]|[-.](js|node|nodejs)$`),
	"pypi":  regexp.MustCompile(`^(python|py)[-.]|[-.](python|py)$`),
	"cargo": regexp.MustCompile(`^rust[-.]|[-.](rs|rust)$`),
}

// repoNamed finds the library behind a record that gives its repo's name: node-tar is tar
// in npm. GitHub publishes most records for libraries and that's how it names them.
func (ix *Index) repoNamed(a cve.Affected) []entry {
	var found []entry
	for kind, affix := range affixes {
		for _, n := range []string{a.Product, a.Vendor} {
			n = strings.ToLower(strings.TrimSpace(n))
			if short := affix.ReplaceAllString(n, ""); short != n && len(short) > 1 {
				found = append(found, ix.byLib[kind+" "+short]...)
			}
		}
	}
	return found
}

var versionNext = regexp.MustCompile(`^(v?\.?\d+(\.\d+)*\S*|before|through|prior|versions?|v\.?|up|<=?)$`)

// described gives the names in a description that a version follows, as in "SQLite 3.46" and
// "GnuTLS before 3.8". Records with no product still say that much.
func described(text string) []string {
	words := strings.Fields(text)
	words = words[:min(len(words), 60)]
	var out []string
	for i, w := range words {
		if i == 0 || !versionNext.MatchString(strings.ToLower(strings.Trim(w, ",;()"))) {
			continue
		}
		// "in binutils readelf before 2.40" names it two words back
		out = append(out, phrases(strings.Join(words[max(0, i-4):i], " "))...)
	}
	return out
}

// written says which registry a description is about. Names of libraries are everyday words,
// such as request and got, so they only count beside their language.
var written = map[string]*regexp.Regexp{
	"npm":          regexp.MustCompile(`(?i)\b(node\.?js|npm|javascript)\b`),
	"gem":          regexp.MustCompile(`(?i)\b(ruby|gem)\b`),
	"pypi":         regexp.MustCompile(`(?i)\b(python|pypi)\b`),
	"python":       regexp.MustCompile(`(?i)\b(python|pypi)\b`),
	"composer":     regexp.MustCompile(`(?i)\b(php|composer)\b`),
	"php-composer": regexp.MustCompile(`(?i)\b(php|composer)\b`),
	"cargo":        regexp.MustCompile(`(?i)\b(rust|crate)\b`),
}

var goItself = regexp.MustCompile(`\bGo (before|through|versions?) ?(before |through )?1\.`)

func (ix *Index) describedLibraries(text string) []entry {
	var found []entry
	for _, phrase := range described(text) {
		for kind, language := range written {
			if language.MatchString(text) {
				found = append(found, ix.byLib[kind+" "+strings.ToLower(phrase)]...)
			}
		}
	}
	if goItself.MatchString(text) {
		found = append(found, ix.byName[squash("Go standard library")]...)
	}
	return found
}

var pypiMarks = regexp.MustCompile(`[-_.]+`)

// libraryKey is what a library is indexed by: its kind and its name as the registry compares it.
func libraryKey(kind, name string) string {
	name = strings.ToLower(name)
	if kind == "pypi" || kind == "python" { // ruamel.yaml is ruamel-yaml
		name = pypiMarks.ReplaceAllString(name, "-")
	}
	return kind + " " + name
}

// Library is one in a public registry.
type Library struct{ Ecosystem, Name string }

// ecosystems are the registries' names in advisories, with what collectors call them.
var ecosystems = map[string][]string{
	"Go": {"golang", "go-module"}, "npm": {"npm"}, "PyPI": {"pypi", "python"}, "crates.io": {"cargo", "rust-crate"}, "NuGet": {"nuget", "dotnet"},
	"RubyGems": {"gem"}, "Packagist": {"composer", "php-composer"}, "Maven": {"maven", "java-archive"},
}

// Listed gives the packages that a distribution or an advisory lists for a CVE. It finds
// what names can't, such as urllib3 bundled in pip, but only once somebody has looked: that
// can take days. So it adds to Match and doesn't replace it.
func (ix *Index) Listed(sources []string, libraries []Library) []Hit {
	var hits []Hit
	seen := map[*collect.Package]bool{}
	add := func(entries []entry) {
		for _, e := range entries {
			if !seen[e.pkg] {
				seen[e.pkg] = true
				hits = append(hits, Hit{e.system, e.pkg, false})
			}
		}
	}
	for _, s := range sources {
		add(ix.bySource[strings.ToLower(s)])
	}
	for _, l := range libraries {
		for _, kind := range ecosystems[l.Ecosystem] {
			add(ix.byLib[libraryKey(kind, l.Name)])
			switch l.Ecosystem {
			case "Go": // a module's next major version has another name
				for major := '2'; major <= '9'; major++ {
					add(ix.byLib[libraryKey(kind, l.Name+"/v"+string(major))])
				}
			case "Maven": // a jar doesn't always say whose it is, so it could be this one
				_, artifact, _ := strings.Cut(l.Name, ":")
				add(ix.byLib[libraryKey(kind, artifact)])
			}
		}
	}
	return hits
}
