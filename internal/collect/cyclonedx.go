package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// bom is the part of a CycloneDX document that says what's installed. CycloneDX is an open
// standard for a list of the software in an application, which Syft, Trivy and cdxgen write.
type bom struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Components  []component `json:"components"`
	Metadata    struct {
		Component component `json:"component"`
	} `json:"metadata"`
}

type component struct {
	Type       string      `json:"type"`
	Name       string      `json:"name"`
	Group      string      `json:"group"`
	Version    string      `json:"version"`
	PURL       string      `json:"purl"`
	Components []component `json:"components"`
}

// kinds turns a package URL's type into what the rest of smm calls it, as Syft does.
var kinds = map[string]string{
	"golang": "go-module", "pypi": "python", "maven": "java-archive", "cargo": "rust-crate",
	"nuget": "dotnet", "composer": "php-composer", "gem": "gem", "npm": "npm",
	"deb": "deb", "rpm": "rpm", "apk": "apk", "generic": "binary",
}

// ParseCycloneDX reads a CycloneDX document in JSON, versions 1.4 to 1.7. Packages are read from
// their package URLs, such as pkg:npm/express@4.18.2, so a component without one is a gap.
func ParseCycloneDX(name string, raw []byte) (Inventory, error) {
	var b bom
	if err := json.Unmarshal(raw, &b); err != nil {
		return Inventory{}, fmt.Errorf("it isn't JSON: %w", err)
	}
	if b.BOMFormat != "CycloneDX" {
		return Inventory{}, errors.New("it isn't a CycloneDX document. Make one with: syft scan <image or folder> -o cyclonedx-json")
	}
	if !slices.Contains([]string{"1.4", "1.5", "1.6", "1.7"}, b.SpecVersion) {
		return Inventory{}, fmt.Errorf("it's CycloneDX %s, while smm reads 1.4 to 1.7", b.SpecVersion)
	}
	inv := Inventory{Name: name}
	seen := map[string]bool{}
	missing := 0
	var walk func([]component)
	walk = func(cs []component) {
		for _, c := range cs {
			walk(c.Components)
			if c.Type == "operating-system" && inv.OS == "" && c.Name != "" {
				inv.OS = strings.TrimSpace(c.Name + " " + c.Version)
				continue
			}
			if c.Type != "library" && c.Type != "application" && c.Type != "framework" && c.Type != "" {
				continue // files, containers, devices and so on aren't packages
			}
			if c.PURL == "" && len(c.Components) > 0 {
				continue // only holds the others
			}
			p, distro, ok := fromPURL(c.PURL)
			if !ok {
				missing++
				continue
			}
			if inv.OS == "" && distro != "" {
				inv.OS = distro
			}
			key := p.Type + "\x00" + p.Name + "\x00" + p.Version
			if seen[key] {
				continue
			}
			seen[key] = true
			inv.Packages = append(inv.Packages, p)
		}
	}
	walk(b.Components)
	if missing > 0 {
		what := fmt.Sprintf("%d entries in the uploaded list have", missing)
		if missing == 1 {
			what = "1 entry in the uploaded list has"
		}
		inv.Gaps = append(inv.Gaps, fmt.Sprintf("%s: %s no package URL, so smm can't tell what they are", name, what))
	}
	if len(inv.Packages) == 0 {
		return inv, errors.New("it lists no packages with a package URL, such as pkg:npm/express@4.18.2")
	}
	return inv, nil
}

// fromPURL reads pkg:type/namespace/name@version?qualifiers#subpath. The distribution is what a
// deb's or apk's distro qualifier says, such as debian-12, as "debian 12".
func fromPURL(purl string) (Package, string, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return Package{}, "", false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	kind, path, ok := strings.Cut(rest, "/")
	if !ok || path == "" {
		return Package{}, "", false
	}
	path, version, _ := strings.Cut(path, "@")
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if d, err := url.PathUnescape(part); err == nil {
			parts[i] = d
		}
	}
	version, _ = url.PathUnescape(version)
	kind = strings.ToLower(kind)
	p := Package{Type: kinds[kind], Version: version}
	if p.Type == "" {
		p.Type = kind
	}
	name := parts[len(parts)-1]
	namespace := strings.Join(parts[:len(parts)-1], "/")
	switch kind {
	case "maven":
		p.Name = name
		if namespace != "" {
			p.Name = namespace + ":" + name
		}
	case "golang", "npm", "composer":
		p.Name = strings.TrimPrefix(strings.Trim(namespace+"/"+name, "/"), "/")
	default: // deb, rpm and apk have the distribution as their namespace, not part of the name
		p.Name = name
	}
	q, _ := url.ParseQuery(query)
	if up := q.Get("upstream"); up != "" && kind != "maven" {
		src, srcVersion, _ := strings.Cut(up, "@")
		if src != p.Name {
			p.Source = src
		}
		if srcVersion != "" && srcVersion != version {
			p.SourceVersion = srcVersion
		}
	}
	distro := ""
	if d := q.Get("distro"); d != "" && (kind == "deb" || kind == "apk" || kind == "rpm") {
		distro = strings.Replace(d, "-", " ", 1)
	}
	return p, distro, p.Name != ""
}
