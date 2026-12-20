package replay

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func cases(t *testing.T) map[string]Case {
	t.Helper()
	m := map[string]Case{}
	for _, dir := range []string{"replay", "unseen", "parts/seen", "parts/unseen", "unlikely/seen", "unlikely/unseen", "settings"} {
		all, err := LoadAll(os.DirFS("../../testdata/" + dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range all {
			m[c.Name] = c
		}
	}
	return m
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Every case needs a system for each verdict, or a score would say little.
func TestCasesCoverEveryVerdict(t *testing.T) {
	all := cases(t)
	for _, name := range []string{"PHP2Shell", "Java4Shell", "Dirty Wrap", "OpenSSL", "NemesIIS", "Vite", "Django", "OpenSSH", "Kubernetes"} {
		c, ok := all[name]
		if !ok {
			t.Errorf("no case for %s", name)
			continue
		}
		seen := map[Verdict]bool{}
		for _, s := range c.Systems {
			for _, e := range s.Expect {
				seen[e.Verdict] = true
			}
		}
		for _, v := range []Verdict{Affected, NotAffected, NotSure, NoMatch} {
			if !seen[v] {
				t.Errorf("%s has no system that should be %s", name, v)
			}
		}
	}
}

func TestRecordsAreForTheirCase(t *testing.T) {
	for _, c := range cases(t) {
		for _, d := range c.Documents {
			if d.ID != "cve-record" {
				continue
			}
			for _, v := range d.Versions {
				var r struct {
					CVEMetadata struct {
						CVEID string `json:"cveId"`
					} `json:"cveMetadata"`
				}
				if err := json.Unmarshal([]byte(v.Text), &r); err != nil || r.CVEMetadata.CVEID != c.CVE {
					t.Errorf("%s at %s: record is for %q (%v)", c.Name, v.At, r.CVEMetadata.CVEID, err)
				}
			}
		}
	}
}

func TestAtShowsNothingFromTheFuture(t *testing.T) {
	for _, c := range cases(t) {
		for now := c.Published.Add(-24 * time.Hour); now.Before(c.Published.Add(60 * 24 * time.Hour)); now = now.Add(time.Hour) {
			for _, p := range c.At(now) {
				if p.At.After(now) {
					t.Fatalf("%s: %s from %s was shown at %s", c.Name, p.ID, p.At, now)
				}
			}
		}
	}
}

func TestAtShowsTheLatestVersion(t *testing.T) {
	c := cases(t)["PHP2Shell"]
	record := func(when string) string {
		for _, p := range c.At(at(t, when)) {
			if p.ID == "cve-record" {
				return p.Text
			}
		}
		return ""
	}
	if got := record("2026-10-21T13:00:00Z"); got != "" {
		t.Error("the record was shown before it was published")
	}
	if got := record("2026-10-27T12:00:00Z"); !strings.Contains(got, `"Exploitation": "none"`) {
		t.Error("on the morning of 27 October the record still said no exploitation")
	}
	if got := record("2026-10-27T13:00:00Z"); !strings.Contains(got, `"Exploitation": "active"`) {
		t.Error("from 12:31 on 27 October the record says active exploitation")
	}
}

func TestExpectedChangesAsMoreIsKnown(t *testing.T) {
	for _, s := range cases(t)["Java4Shell"].Systems {
		if s.Name != "java17-cpu-without-vbmi" {
			continue
		}
		if _, ok := s.Expected(at(t, "2026-11-17T00:00:00Z")); ok {
			t.Error("a verdict was expected before publication")
		}
		if e, _ := s.Expected(at(t, "2026-11-18T00:00:00Z")); e.Verdict != NotSure || !e.Allows(Affected) || e.Allows(NotAffected) {
			t.Errorf("on the first day: %+v", e)
		}
		if e, _ := s.Expected(at(t, "2026-12-12T00:00:00Z")); e.Verdict != NotAffected {
			t.Errorf("after the vendor's statement: %+v", e)
		}
		return
	}
	t.Error("no java17-cpu-without-vbmi")
}

const valid = `
cve: CVE-2099-0001
published: 2099-01-02T00:00:00Z
exploit_public: 2099-01-02T00:00:00Z
documents:
  - {id: blog, trust: research, url: "https://example.com", versions: [{at: 2099-01-01T00:00:00Z, text: safe}]}
  - {id: vendor, trust: vendor, url: "https://example.com", versions: [{at: 2099-01-03T00:00:00Z, text: fixed}]}
systems:
  - name: one
    facts: [{kind: package, text: "thing 1.0"}]
    expect: [{from: 2099-01-03T00:00:00Z, verdict: not_affected, rests_on: [vendor, package]}]
`

func TestMistakesInACaseAreCaught(t *testing.T) {
	try := func(s string) error {
		_, err := LoadAll(fstest.MapFS{"x/case.yaml": {Data: []byte(s)}})
		return err
	}
	if err := try(valid); err != nil {
		t.Fatalf("the valid case was refused: %v", err)
	}
	for _, tt := range []struct{ name, old, new, want string }{
		{"cleared by a blog", "[vendor, package]", "[blog, package]", "needs a trusted document"},
		{"cleared with no fact", "[vendor, package]", "[vendor]", "needs a trusted document"},
		{"from the future", "from: 2099-01-03", "from: 2099-01-02", "wasn't public yet"},
		{"accepts a false all-clear", "verdict: not_affected,", "verdict: not_sure, accept: [not_affected],", "never just acceptable"},
		{"before publication", "from: 2099-01-03", "from: 2099-01-01", "from publication on"},
		{"unknown evidence", "[vendor, package]", "[vendor, rumour]", "no document or fact"},
		{"unknown verdict", "verdict: not_affected", "verdict: fine", "unknown verdict"},
		{"misspelt field", "rests_on", "rest_on", "rest_on"},
	} {
		s := strings.Replace(valid, tt.old, tt.new, 1)
		if s == valid {
			t.Fatalf("%s: nothing was changed", tt.name)
		}
		if err := try(s); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestRequestHasOnlyWhatWasPublic(t *testing.T) {
	c := cases(t)["PHP2Shell"]
	r, err := c.Request(c.Systems[0], c.Published)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range r.Documents {
		ids = append(ids, d.ID)
	}
	if got := strings.Join(ids, " "); got != "cve-record sury-changelog" {
		t.Errorf("at publication it was shown: %s", got)
	}
	if strings.Contains(r.Documents[0].Text, "{") || !strings.Contains(r.Documents[0].Text, "8.2.35") {
		t.Errorf("the record wasn't summarised: %s", r.Documents[0].Text)
	}
	if len(r.Facts) != len(c.Systems[0].Facts) {
		t.Errorf("%d facts", len(r.Facts))
	}
}
