package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

// Fix is what a distribution says about one of its packages in one release.
type Fix struct {
	Release string // such as "debian 13"
	Package string // the source package or for SUSE each package built from it
	Status  Status
	Version string // the first with the fix or the first that isn't affected
	Note    string
	From    Source
}

// Status of a package in a release.
type Status string

const (
	Fixed     Status = "fixed"
	Unfixed   Status = "affected, with no fix yet"
	Clear     Status = "not affected"
	Undecided Status = "not decided yet"
)

// distroNames are the systems that have a source here.
var distroNames = map[string]string{
	"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "el": "Red Hat Enterprise Linux", "sles": "SUSE Linux Enterprise", "wolfi": "Wolfi",
}

var osRelease = regexp.MustCompile(`(?i)^(debian|ubuntu|alpine|red ?hat|rhel|rocky|alma|centos|sles|suse|wolfi)\D*(\d+)?(?:\.(\d+)| SP(\d+))?`)

// Release turns the name a system gives itself into the one used for fixes. It's empty for a
// system with no source here.
func Release(os string) string {
	m := osRelease.FindStringSubmatch(os)
	if m == nil {
		return ""
	}
	minor := m[3] + m[4]
	switch name := strings.ToLower(m[1]); name {
	case "wolfi":
		return "wolfi"
	case "debian":
		return "debian " + m[2]
	case "ubuntu", "alpine":
		return name + " " + m[2] + "." + minor
	case "sles", "suse":
		return "sles " + m[2] + "." + minor
	default: // rebuilds of Red Hat's packages, with the same versions
		return "el " + m[2]
	}
}

// osv reads what OSV has for a distribution. It's asked by CVE number: asking by package
// would tell it what runs here.
func (b Builder) osv(ctx context.Context, distro, id string) ([]Fix, error) {
	page := "https://api.osv.dev/v1/vulns/" + strings.ToUpper(distro) + "-" + id
	raw, err := b.Web.Get(ctx, page)
	if err != nil {
		return nil, notThere(err)
	}
	var v struct {
		Modified, Withdrawn string
		Affected            []struct {
			Package struct{ Ecosystem, Name string }
			Ranges  []struct {
				Type   string
				Events []map[string]string
			}
			Specific struct{ Urgency string } `json:"ecosystem_specific"`
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("osv.dev's record: %w", err)
	}
	if v.Withdrawn != "" {
		return nil, nil
	}
	from := Source{Name: distroNames[distro] + ", through osv.dev", URL: page, Date: day(v.Modified), Trust: "distribution"}
	var out []Fix
	for _, a := range v.Affected {
		_, release, _ := strings.Cut(a.Package.Ecosystem, ":")
		f := Fix{Release: distro + " " + strings.TrimPrefix(release, "v"), Package: a.Package.Name, From: from}
		if a.Specific.Urgency == "unimportant" {
			f.Note = "marked unimportant"
		}
		for _, r := range a.Ranges {
			f.Status, f.Version = Unfixed, ""
			for _, e := range r.Events {
				if e["fixed"] != "" {
					f.Status, f.Version = Fixed, e["fixed"]
				}
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// maxList is room for Debian's whole list, which is 100 MB and growing.
const maxList = 256 << 20

// Sources gives the source packages that Debian and Alpine list for each CVE. Whole lists are
// fetched, so nobody learns which packages matter here. Other distributions mostly use the
// same names. What could be read is given with an error.
func (w *Web) Sources(ctx context.Context) (map[string][]string, error) {
	debian, err := rememberFile(ctx, w, "https://security-tracker.debian.org/tracker/data/json", maxList, debianSources)
	out := make(map[string][]string, len(debian))
	for id, sources := range debian {
		out[id] = slices.Clone(sources)
	}
	return out, errors.Join(err, w.alpineSources(ctx, out))
}

// debianSources reads Debian's list one source package at a time. All of it at once, with the copy
// it replaces, took more memory than the rest of a check together.
func debianSources(f io.Reader) (map[string][]string, error) {
	d := json.NewDecoder(f)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errOtherList
	}
	out := map[string][]string{}
	for d.More() {
		source, err := d.Token()
		if err != nil {
			return nil, errOtherList
		}
		var cves map[string]struct{}
		if err := d.Decode(&cves); err != nil {
			return nil, errOtherList
		}
		for id := range cves {
			out[id] = append(out[id], source.(string))
		}
	}
	if _, err := d.Token(); err != nil || len(out) == 0 { // the closing bracket, so it isn't half a list
		return nil, errOtherList
	}
	return out, nil
}

var alpineBranch = regexp.MustCompile(`href="v3\.(\d+)/"`)

// alpineSources adds what the five newest releases of Alpine have fixed.
func (w *Web) alpineSources(ctx context.Context, into map[string][]string) error {
	const base = "https://secdb.alpinelinux.org/"
	index, err := w.Get(ctx, base)
	if len(index) == 0 {
		return err
	}
	var branches []int
	for _, m := range alpineBranch.FindAllStringSubmatch(string(index), -1) {
		if n, err := strconv.Atoi(m[1]); err == nil {
			branches = append(branches, n)
		}
	}
	if len(branches) == 0 {
		return errOtherList
	}
	slices.Sort(branches)
	for _, n := range branches[max(0, len(branches)-5):] {
		for _, repo := range []string{"main", "community"} {
			raw, err := w.Get(ctx, fmt.Sprintf("%sv3.%d/%s.json", base, n, repo))
			if len(raw) == 0 {
				return err
			}
			var v struct {
				Packages []struct {
					Pkg struct {
						Name     string
						Secfixes map[string][]string
					}
				}
			}
			if json.Unmarshal(raw, &v) != nil || len(v.Packages) == 0 {
				return errOtherList
			}
			for _, p := range v.Packages {
				for _, fixed := range p.Pkg.Secfixes {
					for _, ids := range fixed {
						for id := range strings.FieldsSeq(ids) { // "CVE-2025-1 GHSA-..."
							if !slices.Contains(into[id], p.Pkg.Name) {
								into[id] = append(into[id], p.Pkg.Name)
							}
						}
					}
				}
			}
		}
	}
	return nil
}

var justLinks = regexp.MustCompile(`(?m)^https?://.*\n?`)

var debianReleases = map[string]string{"bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14", "duke": "15"}

// debian reads the tracker's own page for what OSV leaves out: the releases that aren't
// affected and why.
func (b Builder) debian(ctx context.Context, id string) ([]Fix, []Item, error) {
	page := "https://security-tracker.debian.org/tracker/" + id
	raw, err := b.Web.Get(ctx, page)
	if err != nil {
		return nil, nil, notThere(err)
	}
	from := Source{Name: "Debian security tracker", URL: page, Trust: "distribution"}
	var fixes []Fix
	for _, row := range tableRows(raw) {
		// package, type, release, fixed version, urgency, origin, bugs
		if len(row) == 7 && row[1] == "source" && row[3] == "(not affected)" && debianReleases[row[2]] != "" {
			fixes = append(fixes, Fix{Release: "debian " + debianReleases[row[2]], Package: row[0], Status: Clear, From: from})
		}
	}
	var items []Item
	if _, notes, ok := strings.Cut(pageText(raw), "\nNotes\n"); ok {
		notes, _, _ = strings.Cut(notes, "\nSearch for package or bug name:")
		if notes = strings.TrimSpace(notes); justLinks.ReplaceAllString(notes, "") != "" {
			items = append(items, Item{Kind: Statement, Text: notes, From: from})
		}
	}
	return fixes, items, nil
}

var aVersion = regexp.MustCompile(`^\d\S*$`)

var ubuntuReleases = map[string]string{
	"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04",
	"plucky": "25.04", "questing": "25.10", "resolute": "26.04", "stonking": "26.10",
}

func (b Builder) ubuntu(ctx context.Context, id string) ([]Fix, []Item, error) {
	page := "https://ubuntu.com/security/cves/" + id
	raw, err := b.Web.Get(ctx, page+".json")
	if err != nil {
		return nil, nil, notThere(err)
	}
	var v struct {
		Updated    string `json:"updated_at"`
		Mitigation string
		Notes      []struct{ Note string }
		Packages   []struct {
			Name     string
			Statuses []struct {
				Release             string `json:"release_codename"`
				Status, Description string
				Pocket              string
			}
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, nil, fmt.Errorf("ubuntu's record: %w", err)
	}
	from := Source{Name: "Ubuntu security", URL: page, Date: day(v.Updated), Trust: "distribution"}
	var fixes []Fix
	for _, p := range v.Packages {
		for _, s := range p.Statuses {
			if ubuntuReleases[s.Release] == "" {
				continue
			}
			f := Fix{Release: "ubuntu " + ubuntuReleases[s.Release], Package: p.Name, From: from}
			switch s.Status {
			case "released":
				f.Status, f.Version = Fixed, s.Description
				if strings.HasPrefix(s.Pocket, "esm") {
					f.Note = "needs Ubuntu Pro"
				}
			case "not-affected":
				f.Status = Clear
				if aVersion.MatchString(s.Description) {
					f.Version = s.Description
				} else {
					f.Note = s.Description
				}
			case "needed", "pending", "deferred", "ignored":
				f.Status, f.Note = Unfixed, strings.TrimSpace(s.Status+" "+s.Description)
			case "needs-triage":
				f.Status = Undecided
			default: // DNE: not in that release
				continue
			}
			fixes = append(fixes, f)
		}
	}
	var items []Item
	for _, n := range v.Notes {
		if n.Note != "" {
			items = append(items, Item{Kind: Statement, Text: n.Note, From: from})
		}
	}
	if v.Mitigation != "" {
		items = append(items, Item{Kind: Workaround, Text: v.Mitigation, From: from})
	}
	return fixes, items, nil
}

func (b Builder) wolfi(ctx context.Context, id string) ([]Fix, error) {
	const page = "https://packages.wolfi.dev/os/security.json"
	fixes, err := remember(ctx, b.Web, page, maxPage, func(raw []byte) (map[string][]Fix, error) {
		var v struct {
			Packages []struct {
				Pkg struct {
					Name     string
					Secfixes map[string][]string
				}
			}
		}
		if json.Unmarshal(raw, &v) != nil || len(v.Packages) == 0 {
			return nil, errOtherList
		}
		from := Source{Name: "Wolfi", URL: page, Trust: "distribution"}
		out := map[string][]Fix{}
		for _, p := range v.Packages {
			for version, ids := range p.Pkg.Secfixes {
				f := Fix{Release: "wolfi", Package: p.Pkg.Name, Status: Fixed, Version: version, From: from}
				if version == "0" {
					f.Status, f.Version = Clear, ""
				}
				for _, i := range ids {
					out[i] = append(out[i], f)
				}
			}
		}
		return out, nil
	})
	return slices.Clone(fixes[id]), err
}

// vex is the part of a CSAF file that Red Hat and SUSE both fill in.
type vex struct {
	Document struct {
		Tracking struct {
			Released string `json:"current_release_date"`
		}
	}
	Vulnerabilities []struct {
		Status       map[string][]string `json:"product_status"`
		Notes        []struct{ Category, Title, Text string }
		Remediations []struct{ Category, Details string }
		Threats      []struct{ Category, Details string }
	}
}

var (
	// AppStream-9.7.0.Z.MAIN:redis-0:6.2.20-2.el9_7.src, sometimes with ::redis:6 after it
	redHatFixed = regexp.MustCompile(`^[^:]+:(.+)-(\d+:[^-]+-[^-]+?[.+]el(\d+)[^-:]*)\.src(?:::.*)?$`)
	// red_hat_enterprise_linux_9:kernel or :redis:7/redis for a module
	redHatOther = regexp.MustCompile(`^red_hat_enterprise_linux_(\d+):(.+/)?([^/]+?)(?:\.src)?$`)
	suseProduct = regexp.MustCompile(`^SUSE Linux Enterprise [^:\d]*(\d+)(?:\.| SP)?(\d+)?(?:-[A-Z]+)?:(.+)$`)
	suseVersion = regexp.MustCompile(`^(.+)-([^-]+-[^-]+)$`)
)

func (b Builder) redHat(ctx context.Context, id string) ([]Fix, []Item, error) {
	return b.csaf(ctx, "https://security.access.redhat.com/data/csaf/v2/vex/", id, "Red Hat", func(status Status, product string) (Fix, bool) {
		if m := redHatFixed.FindStringSubmatch(product); m != nil && status == Fixed {
			return Fix{Release: "el " + m[3], Package: m[1], Version: strings.TrimPrefix(m[2], "0:")}, true
		}
		if m := redHatOther.FindStringSubmatch(product); m != nil && status != Fixed {
			// one module or container that isn't affected says nothing about the others
			return Fix{Release: "el " + m[1], Package: m[3]}, m[2] == "" || status != Clear
		}
		return Fix{}, false
	})
}

func (b Builder) suse(ctx context.Context, id string) ([]Fix, []Item, error) {
	return b.csaf(ctx, "https://ftp.suse.com/pub/projects/security/csaf-vex/", id, "SUSE", func(status Status, product string) (Fix, bool) {
		m := suseProduct.FindStringSubmatch(product)
		if m == nil {
			return Fix{}, false
		}
		f := Fix{Release: "sles " + m[1] + "." + m[2], Package: m[3]}
		if status == Fixed {
			v := suseVersion.FindStringSubmatch(m[3])
			if v == nil {
				return Fix{}, false
			}
			f.Package, f.Version = v[1], v[2]
		}
		return f, true
	})
}

func (b Builder) csaf(ctx context.Context, base, id, who string, read func(status Status, product string) (Fix, bool)) ([]Fix, []Item, error) {
	page := base + strings.Split(id, "-")[1] + "/" + strings.ToLower(id) + ".json"
	raw, err := b.Web.Get(ctx, page)
	if err != nil {
		return nil, nil, notThere(err)
	}
	var v vex
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, nil, fmt.Errorf("%s's record: %w", who, err)
	}
	from := Source{Name: who, URL: page, Date: day(v.Document.Tracking.Released), Trust: "distribution"}
	var fixes []Fix
	var items []Item
	seen := map[Fix]bool{}
	for _, v := range v.Vulnerabilities {
		for status, products := range v.Status {
			kind := map[string]Status{
				"fixed": Fixed, "first_fixed": Fixed, "recommended": Fixed,
				"known_affected": Unfixed, "known_not_affected": Clear, "under_investigation": Undecided,
			}[status]
			if kind == "" {
				continue
			}
			for _, p := range products {
				f, ok := read(kind, p)
				f.Status, f.From = kind, from
				if ok && !seen[f] {
					seen[f] = true
					fixes = append(fixes, f)
				}
			}
		}
		for _, n := range v.Notes {
			if n.Title == "Statement" {
				items = append(items, Item{Kind: Statement, Text: n.Text, From: from})
			}
		}
		for _, r := range v.Remediations {
			if r.Category == "workaround" {
				items = append(items, Item{Kind: Workaround, Text: r.Details, From: from})
			}
		}
		for _, t := range v.Threats {
			if t.Category == "exploit_status" {
				items = append(items, Item{Kind: ExploitNote, Text: t.Details, From: from})
			}
		}
	}
	return fixes, items, nil
}

// notThere treats a missing page as nothing to say: a distribution has none until it has
// looked, so it's never read as "not affected".
func notThere(err error) error {
	if errors.Is(err, errNotFound) {
		return nil
	}
	return err
}

// day shortens a timestamp.
func day(s string) string { return s[:min(len(s), len("2026-12-19"))] }

var (
	digitRun = regexp.MustCompile(`\d+`)
	ownMark  = map[string]*regexp.Regexp{
		"deb": regexp.MustCompile(`[+~]deb\d+u\d|ubuntu\d`),
		"rpm": regexp.MustCompile(`[.+]el\d|-1[56]\d{4}\.`),
	}
)

// someoneElses marks builds from outside the distribution, which use the same names:
// nginx.org's 1.29.3-1~trixie, Docker's 2.4.1-2~ubuntu.24.04~noble, sury.org's +debsuryorg.
var someoneElses = regexp.MustCompile(`~(bullseye|bookworm|trixie|forky|focal|jammy|noble|resolute)|sury|pgdg|PGDG|remi|\.ngx|mariadb|percona`)

// foreign reports whether a package is or may well be someone else's build.
func foreign(p collect.Package) bool {
	if strings.Contains(strings.ToLower(p.Packager), "nginx") || someoneElses.MatchString(p.Version) {
		return true
	}
	// nginx.org's are numbered just like Alpine's, so it takes knowing who built it
	return p.Type == "apk" && p.Packager == "" && strings.HasPrefix(p.Name, "nginx")
}

// theirs reports whether a package is sure to be the distribution's own build, from the mark
// it puts on updates. nginx.org's 1.29.3 is past Debian's fix in 1.26.3 without having it.
func theirs(p collect.Package) bool {
	if foreign(p) {
		return false
	}
	mark := ownMark[p.Type]
	return p.Type == "apk" || mark != nil && mark.MatchString(p.Version)
}

// shape is a version with its numbers blanked out. Two from the same place look the same.
func shape(v string) string { return digitRun.ReplaceAllString(upstream(v), "#") }

// upstream drops the epoch.
func upstream(v string) string {
	if _, rest, ok := strings.Cut(v, ":"); ok {
		return rest
	}
	return v
}

func epoch(v string) string {
	if e, _, ok := strings.Cut(v, ":"); ok {
		return e
	}
	return "0"
}

// has reports whether an installed package is sure to have a fix. An epoch that only one of
// them has would win whatever the version, so that isn't sure.
func has(p collect.Package, f Fix) bool {
	v := p.Version
	if f.Package != p.Name && p.SourceVersion != "" {
		v = p.SourceVersion
	}
	// Ubuntu's word that a version isn't affected is about the release, so it needn't look the same
	alike := p.Type == "apk" || f.Status == Clear || shape(v) == shape(f.Version)
	return theirs(p) && alike &&
		epoch(v) == epoch(f.Version) && Compare(p.Type, v, f.Version) >= 0
}
