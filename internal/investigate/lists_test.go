package investigate

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

// Debian has its own pydantic package. What it says about that isn't about PyPI's.
func TestADistributionSpeaksForItsOwnPackagesOnly(t *testing.T) {
	c := CaseFile{Record: "CVE-2031-1000", Fixes: []Fix{{Release: "debian 13", Package: "pydantic", Status: Unfixed, From: Source{Name: "Debian", Trust: assess.Distribution}}}}
	pypi := collect.Package{Type: "pypi", Name: "pydantic", Version: "2.14.4"}
	if d := c.Documents("debian 13.7", []collect.Package{pypi}); len(d) != 1 {
		t.Errorf("the assessor would see %+v", d[1:])
	}
	if r := c.Ruling("debian 13.7", pypi); r != NoRuling {
		t.Errorf("ruled %q", r)
	}
}

func TestRuling(t *testing.T) {
	p := collect.Package{Type: "deb", Name: "redis-server", Source: "redis", Version: "5:8.0.2-3+deb13u3"}
	fix := func(s Status, version string) Fix {
		return Fix{Release: "debian 13", Package: "redis", Status: s, Version: version}
	}
	for _, tt := range []struct {
		name  string
		fixes []Fix
		want  Ruling
	}{
		{"older than the fix", []Fix{fix(Fixed, "5:8.0.2-3+deb13u4")}, RuledAffected},
		{"no fix yet", []Fix{fix(Unfixed, "")}, RuledAffected},
		{"has the fix", []Fix{fix(Fixed, "5:8.0.2-3+deb13u1")}, RuledFixed},
		{"not affected", []Fix{fix(Clear, "")}, RuledClear},
		{"not decided", []Fix{fix(Undecided, "")}, NoRuling},
		{"has one fix and not the other", []Fix{fix(Fixed, "5:8.0.2-3+deb13u1"), fix(Fixed, "5:8.0.2-3+deb13u9")}, NoRuling},
		{"nothing said", nil, NoRuling},
	} {
		if got := (CaseFile{Fixes: tt.fixes}).Ruling("debian 13.7", p); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestSources(t *testing.T) {
	const alpine = "https://secdb.alpinelinux.org/"
	empty := `{"packages":[{"pkg":{"name":"x","secfixes":{}}}]}`
	pages := map[string]string{
		"https://security-tracker.debian.org/tracker/data/json": `{"python-pip":{"CVE-2031-1000":{"description":"in urllib3"}},"redis":{"CVE-2031-1001":{}}}`,
		alpine:                          `<a href="v3.9/">v3.9/</a><a href="v3.24/">v3.24/</a>`,
		alpine + "v3.9/main.json":       empty,
		alpine + "v3.9/community.json":  empty,
		alpine + "v3.24/main.json":      `{"packages":[{"pkg":{"name":"busybox","secfixes":{"1.37.0-r14":["CVE-2031-1000 GHSA-xxxx"]}}}]}`,
		alpine + "v3.24/community.json": empty,
	}
	b, _ := builder(t, pages)
	got, err := b.Web.Sources(context.Background())
	if err != nil || !slices.Equal(got["CVE-2031-1000"], []string{"python-pip", "busybox"}) || !slices.Equal(got["CVE-2031-1001"], []string{"redis"}) {
		t.Errorf("got %v, %v", got, err)
	}
	// one list still helps when the other can't be read, but it has to say so
	pages[alpine+"v3.24/main.json"] = "{}"
	b, _ = builder(t, pages)
	if got, err := b.Web.Sources(context.Background()); err == nil || len(got) == 0 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestLibraries(t *testing.T) {
	const advisory = "GHSA-2222-3333-4444"
	b, _ := builder(t, map[string]string{
		"https://api.osv.dev/v1/vulns/" + advisory:         `{"aliases":["CVE-2031-1000"],"affected":[{"package":{"ecosystem":"npm","name":"@sigstore/core"}},{"package":{"ecosystem":"npm","name":"@sigstore/core"}}]}`,
		"https://api.osv.dev/v1/vulns/GHSA-5555-6666-7777": `{"aliases":["CVE-2030-1"],"affected":[{"package":{"ecosystem":"npm","name":"another"}}]}`,
	})
	var r cve.Record
	r.CVEMetadata.CVEID = "CVE-2031-1000"
	for _, g := range []string{advisory, advisory, "GHSA-5555-6666-7777", "GHSA-8888-9999-cccc"} {
		r.Containers.CNA.References = append(r.Containers.CNA.References, cve.Reference{URL: "https://github.com/a/b/security/advisories/" + g})
	}
	got, err := b.Libraries(context.Background(), r)
	if err != nil || !slices.Equal(got, []match.Library{{Ecosystem: "npm", Name: "@sigstore/core"}}) {
		t.Errorf("got %v, %v", got, err)
	}
}

// Log4Shell's record, like most older ones, links to no advisory.
func TestEveryLibrary(t *testing.T) {
	const advisory, log4j = "GHSA-2222-3333-4444", "org.apache.logging.log4j:log4j-core"
	pages := map[string]string{
		"https://api.osv.dev/v1/vulns/CVE-2031-1000": `{"aliases":["` + advisory + `"]}`,
		"https://api.osv.dev/v1/vulns/" + advisory:   `{"aliases":["CVE-2031-1000"],"affected":[{"package":{"ecosystem":"Maven","name":"` + log4j + `"}}]}`,
	}
	b, _ := builder(t, pages)
	var r cve.Record
	r.CVEMetadata.CVEID = "CVE-2031-1000"
	got, err := b.EveryLibrary(context.Background(), r)
	if err != nil || !slices.Equal(got, []match.Library{{Ecosystem: "Maven", Name: log4j}}) {
		t.Errorf("got %v, %v", got, err)
	}
	pages["https://api.osv.dev/v1/vulns/CVE-2031-1000"] = "down"
	b, _ = builder(t, pages)
	if _, err := b.EveryLibrary(context.Background(), r); err == nil {
		t.Error("nobody's told that it couldn't look")
	}
}

func TestNumber(t *testing.T) {
	b, _ := builder(t, map[string]string{
		"https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q":      `{"aliases":["CVE-2021-44228"]}`,
		"https://api.osv.dev/v1/vulns/GHSA-2222-3333-4444":      `{"aliases":[]}`,
		"https://api.github.com/advisories/GHSA-2222-3333-4444": `{"ghsa_id":"GHSA-2222-3333-4444","cve_id":null}`,
		"https://api.github.com/advisories/GHSA-2222-3333-5555": `{"ghsa_id":"GHSA-2222-3333-5555","cve_id":"CVE-2031-1000"}`,
	})
	for in, want := range map[string]string{"ghsa-2222-3333-4444": "GHSA-2222-3333-4444", "GHSA-2222-3333-5555": "CVE-2031-1000", "CVE-2021-44228": "CVE-2021-44228", " cve-2021-44228 ": "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q": "CVE-2021-44228", "ghsa-JFH8-c2jp-5v3q": "CVE-2021-44228"} {
		if got, err := b.Number(context.Background(), in); err != nil || got != want {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
	}
	for in, want := range map[string]string{"": "isn't a CVE number", "nginx": "isn't a CVE number", "CVE-21": "isn't a CVE number", "GHSA-jfh8-c2jp-5v3q/../x": "isn't a CVE number",
		"GHSA-9999-9999-9999": "no public advisory"} {
		if got, err := b.Number(context.Background(), in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
	}
}

func TestDebiansListIsWhole(t *testing.T) {
	for _, bad := range []string{``, `{}`, `[]`, `<html>`, `{"redis":{"CVE-2031-1001":{}}`, `{"redis":{"CVE-2031-1001":{}},"nginx":{"CVE-`, `{"redis":3}`} {
		if got, err := debianSources(strings.NewReader(bad)); err == nil {
			t.Errorf("%q was taken for a whole list: %v", bad, got)
		}
	}
}

// A download that fails or is too big mustn't cost the copy there was.
func TestAFailedDownloadLeavesTheCopy(t *testing.T) {
	const page = "https://example.org/list"
	b, _ := builder(t, map[string]string{page: "the first"})
	if got, err := b.Web.Get(t.Context(), page); err != nil || string(got) != "the first" {
		t.Fatalf("%q, %v", got, err)
	}
	files, err := filepath.Glob(filepath.Join(b.Web.Dir, "*"))
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	old := time.Now().Add(-1000 * time.Hour)
	for _, f := range files {
		if err := os.Chtimes(f, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := b.Web.get(t.Context(), page, 3); err == nil || !strings.Contains(err.Error(), "too big") || len(got) != 0 {
		t.Errorf("too big: %q, %v", got, err)
	}
	after, _ := filepath.Glob(filepath.Join(b.Web.Dir, "*"))
	if !slices.Equal(files, after) {
		t.Errorf("files before %q and after %q", files, after)
	}
	if got, err := b.Web.Get(t.Context(), page); err != nil || string(got) != "the first" {
		t.Errorf("afterwards: %q, %v", got, err)
	}
}
