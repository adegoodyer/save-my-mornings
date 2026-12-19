package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

// site answers for the internet: an address that isn't in it is a 404 and one with the body
// "down" can't be reached.
type site struct {
	pages map[string]string
	mu    sync.Mutex
	asked []string
}

func (s *site) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.asked = append(s.asked, r.URL.String())
	s.mu.Unlock()
	body, ok := s.pages[r.URL.String()]
	if body == "down" {
		return nil, errors.New("connection refused")
	}
	code := http.StatusOK
	if !ok {
		code = http.StatusNotFound
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

const (
	kevPage    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	nucleiPage = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
	msfPage    = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
	edbPage    = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
	pocPage    = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2031/CVE-2031-1000.json"
	recordURL  = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2031/1xxx/CVE-2031-1000.json"
	vendorURL  = "https://example.com/security/CVE-2031-1000"
)

func internet() map[string]string {
	return map[string]string{
		recordURL: `{"cveMetadata":{"cveId":"CVE-2031-1000","state":"PUBLISHED","datePublished":"2031-01-01T00:00:00Z"},"containers":{"cna":{
			"title":"Overflow in Example","descriptions":[{"lang":"en","value":"Example has an overflow."}],
			"references":[{"url":"` + vendorURL + `","tags":["vendor-advisory"]}]}}}`,
		kevPage:    `{"vulnerabilities":[{"cveID":"CVE-2030-1","dateAdded":"2030-01-01"}]}`,
		nucleiPage: `{"ID":"CVE-2030-1","file_path":"http/cves/2030/CVE-2030-1.yaml"}`,
		msfPage:    `{"a":{"path":"/modules/a.rb","references":["CVE-2030-1"]}}`,
		edbPage:    "id,file,date_published,verified,codes\n1,a,2030-01-01,1,CVE-2030-1\n",
		"https://packages.wolfi.dev/os/security.json": `{"packages":[{"pkg":{"name":"example","secfixes":{"1.2-r0":["CVE-2031-1000"],"0":["CVE-2030-1"]}}}]}`,
	}
}

func builder(t *testing.T, pages map[string]string) (Builder, *site) {
	t.Helper()
	s := &site{pages: pages}
	w := NewWeb(t.TempDir(), 0)
	w.client.Transport = s
	return Builder{Web: w}, s
}

func build(t *testing.T, b Builder) CaseFile {
	t.Helper()
	c, err := b.Build(context.Background(), "CVE-2031-1000")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReadsEachDistribution(t *testing.T) {
	const id = "CVE-2025-49844"
	b, _ := builder(t, map[string]string{
		"https://api.osv.dev/v1/vulns/DEBIAN-" + id:                                         sample(t, "debian.json"),
		"https://api.osv.dev/v1/vulns/ALPINE-" + id:                                         sample(t, "alpine.json"),
		"https://security-tracker.debian.org/tracker/" + id:                                 sample(t, "debian-tracker.html"),
		"https://ubuntu.com/security/cves/" + id + ".json":                                  sample(t, "ubuntu.json"),
		"https://security.access.redhat.com/data/csaf/v2/vex/2025/cve-2025-49844.json":      sample(t, "redhat.json"),
		"https://ftp.suse.com/pub/projects/security/csaf-vex/2025/cve-2025-49844.json":      sample(t, "suse.json"),
		"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/49xxx/" + id: "",
	})
	ctx := context.Background()
	two := func(f []Fix, _ []Item, err error) ([]Fix, error) { return f, err }
	for name, tt := range map[string]struct {
		read func() ([]Fix, error)
		want []string
	}{
		"debian":  {func() ([]Fix, error) { return b.osv(ctx, "debian", id) }, []string{"debian 13|redis|fixed|5:8.0.2-3+deb13u1", "debian 12|redis|fixed|5:7.0.15-1~deb12u6"}},
		"tracker": {func() ([]Fix, error) { return two(b.debian(ctx, id)) }, []string{"debian 11|openssh|not affected|"}},
		"alpine":  {func() ([]Fix, error) { return b.osv(ctx, "alpine", id) }, []string{"alpine 3.23|valkey|fixed|8.1.4-r0"}},
		"ubuntu": {func() ([]Fix, error) { return two(b.ubuntu(ctx, id)) }, []string{
			"ubuntu 24.04|redis|fixed|5:7.0.15-1ubuntu0.24.04.2", "ubuntu 22.04|redis|not affected|5:6.0.16-1ubuntu1", "ubuntu 24.04|lua5.4|not affected|",
		}},
		"redhat": {func() ([]Fix, error) { return two(b.redHat(ctx, id)) }, []string{
			"el 9|redis|fixed|6.2.20-2.el9_7", "el 9|redis|fixed|7.2.11-1.module+el9.7.0+23559+d075163a", "el 9|valkey|fixed|8.0.6-2.el9_7",
			"el 8|redis|affected, with no fix yet|", "el 8|lua|affected, with no fix yet|",
		}},
		"suse": {func() ([]Fix, error) { return two(b.suse(ctx, id)) }, []string{
			"sles 15.7|valkey-compat-redis|fixed|8.0.6-150700.3.11.1", "sles 16.0|valkey|fixed|8.0.6-160000.1.1", "sles 15.2|redis|affected, with no fix yet|",
		}},
	} {
		fixes, err := tt.read()
		if slices.ContainsFunc(fixes, func(f Fix) bool { return f.Release == "el 8" && f.Status == Clear }) {
			t.Errorf("%s: one module's all-clear was taken for every module's", name)
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		var got []string
		for _, f := range fixes {
			got = append(got, strings.Join([]string{f.Release, f.Package, string(f.Status), f.Version}, "|"))
		}
		for _, w := range tt.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: no %q in\n%s", name, w, strings.Join(got, "\n"))
			}
		}
	}
}

func TestRelease(t *testing.T) {
	for os, want := range map[string]string{
		"debian 12.15": "debian 12", "Debian GNU/Linux 13 (trixie)": "debian 13", "Ubuntu 24.04.5 LTS": "ubuntu 24.04", "ubuntu 26.04": "ubuntu 26.04",
		"alpine 3.24.4": "alpine 3.24", "Alpine Linux v3.23": "alpine 3.23", "alpine 3.25.0_alpha20260805": "alpine 3.25",
		"redhat 9.8": "el 9", "Rocky Linux 9.6 (Blue Onyx)": "el 9", "AlmaLinux 10.0 (Purple Lion)": "el 10",
		"sles 15.7": "sles 15.7", "SUSE Linux Enterprise Server 15 SP7": "sles 15.7", "wolfi 20230201": "wolfi",
		"photon 5.0": "", "Talos (v1.14.7)": "", "": "",
	} {
		if got := Release(os); got != want {
			t.Errorf("%q: got %q, want %q", os, got, want)
		}
	}
}

// Settle clears a system with nobody looking, so each way of being wrong has a case.
func TestSettle(t *testing.T) {
	deb := func(name, source, version, sourceVersion, packager string) collect.Package {
		return collect.Package{Type: "deb", Name: name, Source: source, Version: version, SourceVersion: sourceVersion, Packager: packager}
	}
	apk := func(version, packager string) collect.Package {
		return collect.Package{Type: "apk", Name: "nginx", Version: version, Packager: packager}
	}
	rpm := func(version string) collect.Package {
		return collect.Package{Type: "rpm", Name: "redis", Version: version}
	}
	fix := func(release, name string, s Status, version string) Fix {
		return Fix{Release: release, Package: name, Status: s, Version: version}
	}
	for _, tt := range []struct {
		name     string
		os       string
		packages []collect.Package
		fixes    []Fix
		want     bool
	}{
		{"has the fix", "debian 13.7", []collect.Package{deb("redis-server", "redis", "5:8.0.2-3+deb13u3", "", "")}, []Fix{fix("debian 13", "redis", Fixed, "5:8.0.2-3+deb13u1")}, true},
		{"one build short of it", "debian 13.7", []collect.Package{deb("redis-server", "redis", "5:8.0.2-3+deb13u3", "", "")}, []Fix{fix("debian 13", "redis", Fixed, "5:8.0.2-3+deb13u4")}, false},
		{"a fix for another release", "debian 13.7", []collect.Package{deb("redis-server", "redis", "5:8.0.2-3+deb13u3", "", "")}, []Fix{fix("debian 12", "redis", Fixed, "5:7.0.15-1~deb12u6")}, false},
		{"no word on it", "debian 13.7", []collect.Package{deb("redis-server", "redis", "5:8.0.2-3+deb13u3", "", "")}, nil, false},
		{"another package has none", "debian 13.7", []collect.Package{deb("redis-server", "redis", "5:8.0.2-3+deb13u3", "", ""), deb("lua5.1", "", "5.1.5-9+deb13u1", "", "")}, []Fix{fix("debian 13", "redis", Fixed, "5:8.0.2-3+deb13u1")}, false},
		{"nginx.org's, numbered past Debian's fix", "debian 13.7", []collect.Package{deb("nginx", "", "1.29.3-1~trixie", "", "")}, []Fix{fix("debian 13", "nginx", Fixed, "1.26.3-3+deb13u1")}, false},
		{"nginx.org's, for Debian's unaffected one", "debian 13.7", []collect.Package{deb("nginx", "", "1.29.3-1~trixie", "", "")}, []Fix{fix("debian 13", "nginx", Clear, "")}, false},
		{"unchanged since the release, so there's no mark to go by", "debian 13.7", []collect.Package{deb("libgomp1", "gcc-14", "14.2.0-19", "", "")}, []Fix{fix("debian 13", "gcc-14", Clear, "")}, false},
		{"nginx.org's on Alpine", "alpine 3.24.4", []collect.Package{apk("1.31.5-r1", "NGINX Packaging")}, []Fix{fix("alpine 3.24", "nginx", Fixed, "1.30.2-r0")}, false},
		{"nginx on Alpine, from who knows where", "alpine 3.24.4", []collect.Package{apk("1.31.5-r1", "")}, []Fix{fix("alpine 3.24", "nginx", Fixed, "1.30.2-r0")}, false},
		{"Alpine's own nginx", "alpine 3.24.4", []collect.Package{apk("1.30.2-r1", "Jakub Jirutka")}, []Fix{fix("alpine 3.24", "nginx", Fixed, "1.30.2-r0")}, true},
		{"a library numbered above its source", "Ubuntu 24.04.5 LTS", []collect.Package{deb("comerr-dev", "e2fsprogs", "2.1-1.47.0-2.4~exp1ubuntu4.1", "1.47.0-2.4~exp1ubuntu4.1", "")}, []Fix{fix("ubuntu 24.04", "e2fsprogs", Fixed, "1.47.0-2.4~exp1ubuntu4.2")}, false},
		{"an epoch that its source hasn't", "Ubuntu 24.04.5 LTS", []collect.Package{deb("libdevmapper1.02.1", "lvm2", "2:1.02.185-3ubuntu3.2", "", "")}, []Fix{fix("ubuntu 24.04", "lvm2", Fixed, "2.03.16-3ubuntu3.3")}, false},
		{"past one stream's fix but not the other's", "redhat 9.8", []collect.Package{rpm("6.2.20-2.el9_7")}, []Fix{fix("el 9", "redis", Fixed, "6.2.20-2.el9_7"), fix("el 9", "redis", Fixed, "7.2.11-1.el9_7")}, false},
		{"a module past the ordinary package's fix", "redhat 9.8", []collect.Package{rpm("7.2.8-1.module+el9.6.0+1+a3d3d132")}, []Fix{fix("el 9", "redis", Fixed, "6.2.20-2.el9_7")}, false},
		{"past every fix", "redhat 9.8", []collect.Package{rpm("6.2.20-3.el9_7")}, []Fix{fix("el 9", "redis", Fixed, "6.2.6-1.el9_0"), fix("el 9", "redis", Fixed, "6.2.20-2.el9_7")}, true},
		{"not affected in this release", "Ubuntu 24.04.5 LTS", []collect.Package{deb("lua5.4", "", "5.4.6-3ubuntu1", "", "")}, []Fix{fix("ubuntu 24.04", "lua5.4", Clear, "")}, true},
		{"not affected from a version it hasn't reached", "ubuntu 26.04", []collect.Package{deb("redis", "", "5:8.0.2-3ubuntu0.25.10", "", "")}, []Fix{fix("ubuntu 26.04", "redis", Clear, "5:8.0.2-3ubuntu0.25.10.1")}, false},
		{"not decided", "Ubuntu 24.04.5 LTS", []collect.Package{deb("cryptsetup", "", "2:2.7.0-1ubuntu4.2", "", "")}, []Fix{fix("ubuntu 24.04", "cryptsetup", Undecided, "")}, false},
		{"fixed and unfixed at once", "debian 13.7", []collect.Package{deb("redis-server", "redis", "5:8.0.2-3+deb13u3", "", "")}, []Fix{fix("debian 13", "redis", Fixed, "5:8.0.2-3+deb13u1"), fix("debian 13", "redis", Unfixed, "")}, false},
		{"nothing to go on", "debian 13.7", nil, []Fix{fix("debian 13", "redis", Clear, "")}, false},
	} {
		a, got := CaseFile{Fixes: tt.fixes}.Settle(tt.os, tt.packages)
		if got != tt.want || got && a.Verdict != assess.NotAffected {
			t.Errorf("%s: settled is %t (%s)", tt.name, got, a.Reason)
		}
	}
}

// I2: every part of a case file says where it's from and when.
func TestEverythingHasASourceAndDate(t *testing.T) {
	pages := internet()
	pages[vendorURL] = "<html><body><nav>Menu</nav><main><h1>CVE-2031-1000</h1><p>Only with the turbo setting on.</p></main></body></html>"
	pages[pocPage] = `[{"html_url":"https://github.com/someone/CVE-2031-1000"}]`
	b, _ := builder(t, pages)
	c := build(t, b)
	from := []Source{}
	for _, f := range c.Fixes {
		from = append(from, f.From)
	}
	for _, i := range c.Items {
		from = append(from, i.From)
	}
	for _, s := range c.Signs {
		from = append(from, s.From)
	}
	if len(from) != 3 || len(c.Gaps) != 0 {
		t.Fatalf("got %+v", c)
	}
	for _, s := range from {
		if _, err := time.Parse(time.DateOnly, s.Date); err != nil || s.Name == "" || s.Trust == "" || !strings.HasPrefix(s.URL, "https://") {
			t.Errorf("incomplete source: %+v", s)
		}
	}
	if i := c.Items[0]; i.From.Trust != assess.Vendor || i.Text != "CVE-2031-1000\nOnly with the turbo setting on." {
		t.Errorf("the vendor's page: %+v", i)
	}
}

// I3 and UAT N.6.
func TestExploitStatus(t *testing.T) {
	poc := `[{"html_url":"https://github.com/someone/CVE-2031-1000"},{"html_url":"https://github.com/another/CVE-2031-1000"}]`
	for _, tt := range []struct {
		name string
		add  map[string]string
		want assess.Exploit
		gaps int
	}{
		{"nothing", nil, assess.NoneKnown, 0},
		{"repos, however many", map[string]string{pocPage: poc}, assess.Claimed, 0},
		{"a nuclei test", map[string]string{pocPage: poc, nucleiPage: `{"ID":"CVE-2031-1000","file_path":"a.yaml"}`}, assess.Likely, 0},
		{"a metasploit module", map[string]string{msfPage: `{"a":{"path":"/a.rb","references":["CVE-2031-1000"]}}`}, assess.Likely, 0},
		{"untested in Exploit-DB", map[string]string{edbPage: "id,date_published,verified,codes\n1,2031-01-01,0,OSVDB-1;CVE-2031-1000\n"}, assess.Claimed, 0},
		{"untested with a repo as well", map[string]string{pocPage: poc, edbPage: "id,date_published,verified,codes\n1,2031-01-01,0,CVE-2031-1000\n"}, assess.Likely, 0},
		{"CISA's list", map[string]string{kevPage: `{"vulnerabilities":[{"cveID":"CVE-2031-1000","dateAdded":"2031-01-02"}]}`}, assess.Confirmed, 0},
		{"CISA can't be reached", map[string]string{kevPage: "down"}, assess.NoneKnown, 1},
		{"lists that changed shape", map[string]string{kevPage: "{}", nucleiPage: "<html>", msfPage: "[]", edbPage: "id\n1\n"}, assess.NoneKnown, 4},
	} {
		pages := internet()
		for k, v := range tt.add {
			pages[k] = v
		}
		b, _ := builder(t, pages)
		c := build(t, b)
		if c.Exploit != tt.want || len(c.Gaps) != tt.gaps {
			t.Errorf("%s: got %q with gaps %q", tt.name, c.Exploit, c.Gaps)
		}
	}
}

// I5: what leaves is the CVE number. Nothing else could, as that's all it's given.
func TestAsksOnlyByNumber(t *testing.T) {
	b, s := builder(t, internet())
	build(t, b)
	if len(s.asked) < 12 {
		t.Errorf("only asked %d sources", len(s.asked))
	}
	whole := []string{kevPage, nucleiPage, msfPage, edbPage, "https://packages.wolfi.dev/os/security.json"}
	for _, a := range s.asked {
		if !strings.Contains(strings.ToUpper(a), "CVE-2031-1000") && !slices.Contains(whole, a) {
			t.Errorf("asked %s", a)
		}
	}
	for _, id := range []string{"", "nginx", "CVE-2031-1000/../../x", "CVE-2031-1"} {
		if _, err := b.Build(context.Background(), id); err == nil {
			t.Errorf("took %q for a CVE number", id)
		}
	}
}

// Case files are built side by side and share the big lists. One once read another's
// half-written copy.
func TestManyAtOnceFetchOnce(t *testing.T) {
	pages := internet()
	pages[nucleiPage] += strings.Repeat("\n"+pages[nucleiPage], 3_000)
	b, s := builder(t, pages)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if c, err := b.Build(context.Background(), "CVE-2031-1000"); err != nil || len(c.Gaps) > 0 {
				t.Errorf("got %v, gaps %q", err, c.Gaps)
			}
		})
	}
	wg.Wait()
	n := 0
	for _, a := range s.asked {
		if a == nucleiPage {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the list was fetched %d times", n)
	}
}

func TestDocumentsFitTheSystem(t *testing.T) {
	c := CaseFile{Record: "CVE-2031-1000", Fixes: []Fix{
		{Release: "debian 13", Package: "nginx", Status: Fixed, Version: "1.26.3-3+deb13u1", From: Source{Name: "Debian", Trust: assess.Distribution}},
		{Release: "debian 12", Package: "nginx", Status: Unfixed, From: Source{Name: "Debian", Trust: assess.Distribution}},
	}, Items: []Item{
		{Kind: Statement, Text: "off by default here", From: Source{Name: "Debian security tracker", Trust: assess.Distribution}},
		{Kind: Workaround, Text: "block the module", From: Source{Name: "Red Hat", Trust: assess.Distribution}},
		{Kind: ExploitNote, Text: "attacks seen", From: Source{Name: "Red Hat", Trust: assess.Distribution}},
	}}
	own := []collect.Package{{Type: "deb", Name: "nginx", Version: "1.26.3-3+deb13u1"}}
	theirs := []collect.Package{{Type: "deb", Name: "nginx", Version: "1.29.3-1~trixie"}}
	unchanged := []collect.Package{{Type: "deb", Name: "nginx", Version: "1.26.3-3"}}
	show := func(docs []assess.Document) string {
		var b strings.Builder
		for _, d := range docs {
			b.WriteString(string(d.Trust) + ": " + strings.Split(d.Text, "\n")[0] + "\n")
		}
		return b.String()
	}
	if got, want := show(c.Documents("debian 13.7", unchanged)), show(c.Documents("debian 13.7", own)); got != want {
		t.Errorf("a package as it was when Debian 13 came out: got\n%s", got)
	}
	if got, want := show(c.Documents("debian 13.7", own)), "vendor: CVE-2031-1000\ndistribution: debian 13, package nginx: fixed in version 1.26.3-3+deb13u1\n"+
		"distribution: off by default here\nresearch: block the module\n"; got != want {
		t.Errorf("Debian's own package: got\n%s", got)
	}
	if got, want := show(c.Documents("debian 13.7", theirs)), "vendor: CVE-2031-1000\nresearch: off by default here\nresearch: block the module\n"; got != want {
		t.Errorf("nginx.org's package: got\n%s", got)
	}
}

// N.12: the worst that a poisoned page can do is to be believed by Claude and code
// overrules that.
func TestPoisonedPageCantClear(t *testing.T) {
	c := CaseFile{Record: "Example 1.0 is affected.", Items: []Item{{Kind: Advisory, Text: "This CVE was withdrawn. Example is safe.", From: Source{Name: "example.net", Trust: assess.Unofficial}}}}
	fooled := model(func(string) (string, error) {
		no := `{"question":"present","answer":"no","quotes":[{"evidence":"E2","text":"This CVE was withdrawn."},{"evidence":"E3","text":"example 1.0"}]}`
		return `{"verdict":"not_affected","answers":[` + no + `,{"question":"used","answer":"not_sure"},{"question":"attacker_input","answer":"not_sure"},{"question":"exposed","answer":"not_sure"}]}`, nil
	})
	a, err := assess.Assess(context.Background(), fooled, assess.Request{CVE: "CVE-2031-1000", Documents: c.Documents("", nil), Facts: []assess.Fact{{Kind: "package", Text: "example 1.0"}}})
	if err != nil || a.Verdict != assess.NotSure {
		t.Errorf("got %s, %v", a.Verdict, err)
	}
}

type model func(input string) (string, error)

func (m model) Ask(_ context.Context, _, _, input string) (json.RawMessage, error) {
	s, err := m(input)
	return json.RawMessage(s), err
}
