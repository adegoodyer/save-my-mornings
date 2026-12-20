package match

import (
	"slices"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

func image(name, version string, more ...collect.Package) collect.Inventory {
	return collect.Inventory{Name: name, Packages: append(more, collect.Package{Type: "container image", Name: name, Version: version, Ref: "docker.io/acme/" + name})}
}

func golang(name, version string) collect.Package {
	return collect.Package{Type: "golang", Name: name, Version: version}
}

func advisory(repo string, affected ...cve.Affected) cve.Record {
	var r cve.Record
	r.CVEMetadata.CVEID = "GHSA-2222-3333-4444"
	r.Containers.CNA = cve.Container{Affected: affected}
	if repo != "" {
		r.Containers.CNA.References = []cve.Reference{{URL: "https://github.com/" + repo + "/security/advisories/GHSA-2222-3333-4444"}}
	}
	return r
}

func fixedIn(product, kind string, fixes ...string) cve.Affected {
	a := cve.Affected{Product: product, CollectionURL: kind}
	for _, f := range fixes {
		a.Versions = append(a.Versions, cve.Version{Version: "0", Status: "affected", LessThan: f})
	}
	return a
}

// A program is told from the libraries in it, as only its own advisories are about the version
// that runs.
func TestMainRepo(t *testing.T) {
	for _, tt := range []struct {
		pkg   collect.Package
		image collect.Package
		want  string
	}{
		{golang("github.com/argoproj/argo-cd/v3", "v3.6.6+dirty"), collect.Package{Name: "argocd", Version: "v3.6.6"}, "argoproj/argo-cd"},
		{golang("github.com/goharbor/harbor/src", ""), collect.Package{Name: "harbor-core", Version: "v2.16.0"}, "goharbor/harbor"},
		{golang("github.com/moby/buildkit", "v0.35.2"), collect.Package{Name: "buildkit", Version: "v0.35.2-rootless"}, "moby/buildkit"},
		{golang("github.com/klauspost/compress", "v1.18.2"), collect.Package{Name: "velero", Version: "v1.18.2"}, ""}, // by chance
		{golang("github.com/argoproj/argo-cd/v3", "v3.4.2"), collect.Package{Name: "kargo", Version: "v1.12.10"}, ""},
		{golang("golang.org/x/net", ""), collect.Package{}, ""},
		{collect.Package{Type: "npm", Name: "github.com/a/b"}, collect.Package{}, ""},
	} {
		if got := MainRepo(tt.pkg, tt.image); got != tt.want {
			t.Errorf("%s %s in %s: got %q, want %q", tt.pkg.Name, tt.pkg.Version, tt.image.Name, got, tt.want)
		}
	}
}

func TestAdvised(t *testing.T) {
	argo := advisory("ArgoProj/argo-cd", fixedIn("github.com/argoproj/argo-cd/v2", "Go"), fixedIn("github.com/argoproj/argo-cd/v3", "Go", "3.5.13", "3.6.7"))
	argo.Containers.CNA.Affected[0].Versions = []cve.Version{{Version: "2.0.0", Status: "affected"}} // never fixed
	follow := []Project{{Repo: "argoproj/argo-cd", Names: []string{"argocd"}}, {Repo: "goharbor/harbor", Names: []string{"acme/harbor-core"}}, {Repo: "someone/else", Names: []string{"kargo"}}}
	for _, tt := range []struct {
		name     string
		system   collect.Inventory
		advisory cve.Record
		projects []Project
		want     []string
		fixed    bool
	}{
		{"by its name", image("argocd", "v3.6.6"), argo, follow, []string{"argocd"}, false},
		{"and its program", image("argocd", "v3.6.6", golang("github.com/argoproj/argo-cd/v3", "v3.6.6+dirty")), argo, follow, []string{"argocd", "github.com/argoproj/argo-cd/v3"}, false},
		{"v2 has no fix, but this is v3 and has", image("argocd", "v3.6.7"), argo, follow, []string{"argocd"}, true},
		{"past one fix of two", image("argocd", "v3.5.13"), argo, follow, []string{"argocd"}, false},
		{"an older line with no fix", image("argocd", "v2.9.0"), argo, follow, []string{"argocd"}, false},
		{"no version to go by", image("argocd", "sha-1234abc"), argo, follow, []string{"argocd"}, false},
		{"not followed, so only as a library", image("argocd", "v3.6.6", golang("github.com/argoproj/argo-cd/v3", "v3.6.6+dirty")), argo, nil, []string{"github.com/argoproj/argo-cd/v3"}, false},
		{"a library in somebody else's program", image("kargo", "v1.12.10", golang("github.com/argoproj/argo-cd/v3", "v3.6.7")), argo, follow, []string{"github.com/argoproj/argo-cd/v3"}, true},
		{"a fix from another major version, when its program says what it is", image("argocd", "v3.6.6", golang("github.com/argoproj/argo-cd/v3", "v3.6.6+dirty")),
			advisory("argoproj/argo-cd", fixedIn("github.com/argoproj/argo-cd/v2", "Go", "2.13.0")), follow, []string{"argocd", "github.com/argoproj/argo-cd/v3"}, true},
		{"and when only its image does, which may be numbered in another way", image("argocd", "v3.6.6"),
			advisory("argoproj/argo-cd", fixedIn("github.com/argoproj/argo-cd/v2", "Go", "2.13.0")), follow, []string{"argocd"}, false},
		{"numbered by date, while its program is too old", image("argocd", "2026.11.0", golang("github.com/argoproj/argo-cd/v3", "v3.6.6+dirty")),
			argo, follow, []string{"argocd", "github.com/argoproj/argo-cd/v3"}, false},
		{"another major version with no fix named", image("argocd", "v3.6.6", golang("github.com/argoproj/argo-cd/v3", "v3.6.6+dirty")),
			advisory("argoproj/argo-cd", cve.Affected{Product: "argo-cd", Versions: []cve.Version{{Version: "2.0.0", Status: "affected"}}}), follow, []string{"argocd", "github.com/argoproj/argo-cd/v3"}, false},
		{"something else", image("nginx", "1.29"), argo, follow, nil, false},
		{"its program has no version, but its image does", image("harbor-core", "v2.16.1", golang("github.com/goharbor/harbor/src", "")),
			advisory("goharbor/harbor", fixedIn("harbor", "", "2.16.1")), follow, []string{"harbor-core", "github.com/goharbor/harbor/src"}, true},
		{"and isn't past the fix", image("harbor-core", "v2.16.0", golang("github.com/goharbor/harbor/src", "")),
			advisory("goharbor/harbor", fixedIn("harbor", "", "2.16.1")), follow, []string{"harbor-core", "github.com/goharbor/harbor/src"}, false},
		{"GitHub's own, about a library", image("shop", "1", collect.Package{Type: "npm", Name: "axios", Version: "1.2.0"}), advisory("", fixedIn("axios", "npm", "1.3.0")), nil, []string{"axios"}, false},
		{"and one that's fixed", image("shop", "1", collect.Package{Type: "npm", Name: "axios", Version: "1.3.0"}), advisory("", fixedIn("axios", "npm", "1.3.0")), nil, []string{"axios"}, true},
		{"the same name in another registry", image("shop", "1", collect.Package{Type: "pypi", Name: "axios", Version: "1.2.0"}), advisory("", fixedIn("axios", "npm", "1.3.0")), nil, nil, false},
	} {
		hits := NewIndex([]collect.Inventory{tt.system}, Book{}).Advised(tt.advisory, tt.projects)
		var got []string
		for _, h := range hits {
			got = append(got, h.Package.Name)
			if h.Fixed != tt.fixed {
				t.Errorf("%s: %s is fixed: %t", tt.name, h.Package.Name, h.Fixed)
			}
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}
