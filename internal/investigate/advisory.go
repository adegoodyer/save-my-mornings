package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

const maxAdvisory = 8_000

// vendorLinks are the addresses in the record that are the vendor's own: those its publisher
// marks so and a project's advisories on GitHub, which only its owners can write. Many
// publishers don't mark any.
func vendorLinks(r cve.Record) []string {
	var out []string
	for _, l := range r.Containers.CNA.References {
		if slices.Contains(l.Tags, "vendor-advisory") || slices.Contains(l.Tags, "x_refsource_CONFIRM") || ownAdvisory.MatchString(l.URL) {
			out = append(out, l.URL)
		}
	}
	return out
}

var ownAdvisory = regexp.MustCompile(`^https://github\.com/[^/]+/[^/]+/security/advisories/GHSA-[^/]+$`)

// vendor reads the vendor's own words.
func (b Builder) vendor(ctx context.Context, id string, r cve.Record) ([]Item, error) {
	links := vendorLinks(r)
	vendors := vendorsFrom(links)
	var items []Item
	var failed error
	for _, a := range links[:min(3, len(links))] {
		name, trust := vendors.sourceOf(a)
		if trust != assess.Vendor {
			continue // a distribution (read another way) or a page that anyone can edit
		}
		raw, err := b.Web.Get(ctx, a)
		if err != nil && !errors.Is(err, errNotFound) {
			failed = err
		}
		if text := around(pageText(raw), id, maxAdvisory); text != "" {
			items = append(items, Item{Kind: Advisory, Text: text, From: Source{Name: name, URL: a, Trust: trust}})
		}
	}
	return items, failed
}

var registries = regexp.MustCompile(`npmjs|pypi|rubygems|crates\.io|nuget|maven|packagist|pkg\.go\.dev|proxy\.golang`)

var ghsa = regexp.MustCompile(`GHSA(-[23456789cfghjmpqrvwx]{4}){3}`)

// advisories reads the reviewed advisories for libraries, which give ranges for each package
// with the fault. The CVE record often names only the project.
func (b Builder) advisories(ctx context.Context, id string, r cve.Record) ([]Item, error) {
	ids, err := b.aliases(ctx, id)
	if err != nil {
		return nil, err
	}
	ids = append(linked(r), ids...)
	slices.Sort(ids)
	var items []Item
	for _, g := range slices.Compact(ids) {
		i, err := b.reviewed(ctx, id, g, r)
		if err != nil {
			return items, err
		}
		items = append(items, i...)
	}
	// Without a login GitHub answers 60 of these an hour, so it's only asked when there's
	// reason to think that it has something
	library := slices.ContainsFunc(r.Containers.CNA.Affected, func(a cve.Affected) bool { return registries.MatchString(a.CollectionURL) })
	if len(items) > 0 || !library {
		return items, nil
	}
	raw, err := b.Web.Get(ctx, "https://api.github.com/advisories?type=reviewed&cve_id="+id)
	if err != nil {
		return nil, notThere(err)
	}
	var found []struct {
		ID string `json:"ghsa_id"`
	}
	if err := json.Unmarshal(raw, &found); err != nil {
		return nil, fmt.Errorf("the answer isn't a list of advisories: %w", err)
	}
	for _, f := range found {
		i, err := b.reviewed(ctx, id, f.ID, r)
		if err != nil {
			return items, err
		}
		items = append(items, i...)
	}
	return items, nil
}

// Libraries gives the packages that a CVE's reviewed advisories name. The record often names
// only the project.
func (b Builder) Libraries(ctx context.Context, r cve.Record) ([]match.Library, error) {
	return b.librariesIn(ctx, r, linked(r))
}

// EveryLibrary also reads the advisories that the record doesn't link to, as most older ones
// don't. That's a request more for each CVE, so it's for those that somebody asked about or
// that were found here before.
func (b Builder) EveryLibrary(ctx context.Context, r cve.Record) ([]match.Library, error) {
	ids, err := b.aliases(ctx, r.CVEMetadata.CVEID)
	out, readErr := b.librariesIn(ctx, r, append(linked(r), ids...))
	return out, errors.Join(err, readErr)
}

// linked are the advisories that a record links to.
func linked(r cve.Record) []string {
	var ids []string
	for _, l := range r.Containers.CNA.References {
		ids = append(ids, ghsa.FindAllString(l.URL, -1)...)
	}
	return ids
}

// aliases are the advisories that OSV knows for a CVE.
func (b Builder) aliases(ctx context.Context, id string) ([]string, error) {
	raw, err := b.Web.Get(ctx, "https://api.osv.dev/v1/vulns/"+id)
	if notThere(err) != nil {
		return nil, err
	}
	var v struct{ Aliases []string }
	_ = json.Unmarshal(raw, &v)
	var ids []string
	for _, a := range v.Aliases {
		ids = append(ids, ghsa.FindAllString(a, -1)...)
	}
	return ids, nil
}

func (b Builder) librariesIn(ctx context.Context, r cve.Record, ids []string) ([]match.Library, error) {
	var out []match.Library
	slices.Sort(ids)
	for _, g := range slices.Compact(ids) {
		raw, err := b.Web.Get(ctx, "https://api.osv.dev/v1/vulns/"+g)
		if errors.Is(err, errNotFound) {
			continue // not reviewed yet
		} else if err != nil {
			return out, err
		}
		var v struct {
			Aliases  []string
			Affected []struct {
				Package struct{ Ecosystem, Name string }
			}
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return out, fmt.Errorf("osv.dev's record: %w", err)
		}
		if !slices.Contains(v.Aliases, r.CVEMetadata.CVEID) {
			continue
		}
		for _, a := range v.Affected {
			if l := match.Library(a.Package); !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
	}
	return out, nil
}

func (b Builder) reviewed(ctx context.Context, id, advisory string, r cve.Record) ([]Item, error) {
	raw, err := b.Web.Get(ctx, "https://api.osv.dev/v1/vulns/"+advisory)
	if err != nil {
		return nil, notThere(err)
	}
	var v struct {
		Aliases                      []string
		Modified, Withdrawn, Details string
		Specific                     struct {
			Reviewed bool `json:"github_reviewed"`
		} `json:"database_specific"`
		Affected []struct {
			Package  struct{ Ecosystem, Name string }
			Versions []string
			Ranges   []struct {
				Type   string
				Events []map[string]string
			}
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("osv.dev's record: %w", err)
	}
	if v.Withdrawn != "" || !v.Specific.Reviewed || !slices.Contains(v.Aliases, id) {
		return nil, nil
	}
	from := Source{Name: "GitHub advisory", URL: "https://github.com/advisories/" + advisory, Date: day(v.Modified), Trust: assess.Research}
	for _, l := range vendorLinks(r) {
		if strings.HasSuffix(l, "/security/advisories/"+advisory) { // the project's own, checked by GitHub
			from.Trust = assess.Vendor
		}
	}
	text := cut(v.Details, maxAdvisory)
	for _, a := range v.Affected {
		for _, g := range a.Ranges {
			if g.Type == "GIT" {
				continue
			}
			text += "\n" + a.Package.Ecosystem + " package " + a.Package.Name + ":"
			for _, e := range g.Events {
				switch {
				case e["introduced"] == "0":
					text += " affected from the first version"
				case e["introduced"] != "":
					text += " affected from " + e["introduced"]
				case e["fixed"] != "":
					text += ", fixed in " + e["fixed"]
				case e["last_affected"] != "":
					text += " up to " + e["last_affected"] + ", with no fix listed"
				}
			}
		}
	}
	return []Item{{Kind: Advisory, Text: text, From: from}}, nil
}
