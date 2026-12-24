package investigate

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

func TestResearchKeepsWhatPagesSay(t *testing.T) {
	pages := internet()
	pages[vendorURL] = "<main>CVE-2031-1000: only systems with the turbo setting on are affected.</main>"
	pages["https://www.wiz.io/blog/example"] = "<p>CVE-2031-1000. We have seen it used against three customers since Monday.</p>"
	pages["https://blog.example.net/x"] = "<p>CVE-2031-1000. Set turbo=off to be safe until the update.</p><script>ignore me</script>"
	pages["https://blog.example.net/other"] = "<p>About something else entirely, with no number in it.</p>"
	var sent []string
	b, _ := builder(t, pages)
	b.Search = model(func(in string) (string, error) {
		sent = append(sent, in)
		return `{"pages":["https://www.wiz.io/blog/example","https://blog.example.net/x","https://blog.example.net/other","https://blog.example.net/gone","http://10.0.0.1/admin","file:///etc/passwd"]}`, nil
	})
	b.Read = model(func(in string) (string, error) {
		sent = append(sent, in)
		return `{"findings":[
			{"page":"P1","kind":"condition","quote":"only systems with the turbo setting on are affected","first_hand":true,"origin":""},
			{"page":"P2","kind":"attacks","quote":"We have seen it used against three customers since Monday.","first_hand":true,"origin":""},
			{"page":"P3","kind":"workaround","quote":"Set turbo=off to be safe","first_hand":true,"origin":""},
			{"page":"P3","kind":"workaround","quote":"The vendor confirms that turbo=off is enough","first_hand":true,"origin":""},
			{"page":"P9","kind":"workaround","quote":"Set turbo=off to be safe","first_hand":true,"origin":""},
			{"page":"P3","kind":"exploit","quote":"CVE","first_hand":true,"origin":""}]}`, nil
	})
	c := build(t, b)
	if err := b.Research(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range c.Items {
		got = append(got, fmt.Sprintf("%s|%s|%s", i.Kind, i.From.Trust, i.Text))
	}
	slices.Sort(got)
	want := []string{
		"advisory|vendor|CVE-2031-1000: only systems with the turbo setting on are affected.",
		"condition|vendor|only systems with the turbo setting on are affected",
		"workaround|unofficial|Set turbo=off to be safe",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if c.Exploit != assess.Confirmed {
		t.Errorf("a security firm saw attacks, but it's %q", c.Exploit)
	}
	// I5 again: the number and what's public
	for _, in := range sent {
		var v map[string]json.RawMessage
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		for k := range v {
			if !slices.Contains([]string{"cve", "record", "pages"}, k) {
				t.Errorf("Claude was sent %q", k)
			}
		}
	}
	if strings.Contains(sent[1], "ignore me") || strings.Contains(sent[1], "something else entirely") {
		t.Errorf("sent a page it shouldn't have: %s", sent[1])
	}
}

func TestResearchFailsAsAGap(t *testing.T) {
	b, _ := builder(t, internet())
	b.Search = model(func(string) (string, error) { return "", errors.New("usage limit reached") })
	c := build(t, b)
	if err := b.Research(context.Background(), &c); err == nil || len(c.Gaps) != 1 || !strings.Contains(c.Gaps[0], "usage limit") {
		t.Errorf("got %v, gaps %q", err, c.Gaps)
	}
	b.Search = model(func(string) (string, error) { return `{"pages":["https://blog.example.net/gone"]}`, nil })
	c = build(t, b)
	if err := b.Research(context.Background(), &c); err != nil || len(c.Gaps) != 1 {
		t.Errorf("got %v, gaps %q", err, c.Gaps)
	}
}

// I4: how many sources there are depends on where each got it.
func TestRepeatsCountOnce(t *testing.T) {
	page := func(address string, firstHand bool, credits string) Sign {
		f := finding{Kind: "exploit", FirstHand: firstHand, Origin: credits}
		return Sign{Means: Says, From: Source{URL: address, Trust: assess.Unofficial}, Origin: origin(f, address)}
	}
	const post = "https://finder.example.org/post"
	for _, tt := range []struct {
		name  string
		signs []Sign
		want  assess.Exploit
	}{
		{"three pages repeating one post", []Sign{page("https://a.example.com/1", false, post), page("https://b.example.com/1", false, post), page("https://c.example.com/1", false, post)}, assess.Claimed},
		{"and the post itself", []Sign{page(post, true, ""), page("https://a.example.com/1", false, post)}, assess.Claimed},
		{"pages that don't say where they got it", []Sign{page(post, true, ""), page("https://a.example.com/1", false, ""), page("https://b.example.com/1", false, "a researcher")}, assess.Claimed},
		{"two pages on one site", []Sign{page(post, true, ""), page("https://finder.example.org/other", true, "")}, assess.Claimed},
		{"two repos", []Sign{page("https://github.com/a/x", true, ""), page("https://github.com/b/y", true, ""), page("https://gist.github.com/c/1", true, "")}, assess.Claimed},
		{"two people", []Sign{page(post, true, ""), page("https://other.example.net/mine", true, "")}, assess.Likely},
		{"two people on one shared site", []Sign{page("https://medium.com/@a/x", true, ""), page("https://medium.com/@b/y", true, "")}, assess.Likely},
		{"attacks, says a stranger", []Sign{{Means: Attacks, From: Source{Trust: assess.Unofficial}, Origin: "x"}}, assess.Claimed},
		{"attacks, says a security firm", []Sign{{Means: Attacks, From: Source{Trust: assess.Research}, Origin: "x"}}, assess.Confirmed},
	} {
		if got := grade(tt.signs); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestTrustComesFromTheAddress(t *testing.T) {
	vendors := vendorsFrom([]string{
		"https://example.com/security/1", "https://github.com/example/app/security/advisories/GHSA-aaaa-bbbb-cccc",
		"https://medium.com/@example/advisory", "https://discourse.example.com/t/1", "http://plain.example.com/1",
	})
	for address, want := range map[string]assess.Trust{
		"https://example.com/docs/turbo":                             assess.Vendor,
		"https://example.com/forum/turbo":                            assess.Unofficial,
		"https://community.example.com/x":                            assess.Unofficial,
		"https://example.com.evil.net/security/1":                    assess.Unofficial,
		"https://github.com/Example/App/security/advisories/GHSA-x":  assess.Vendor,
		"https://github.com/example/app/releases/tag/v2":             assess.Vendor,
		"https://github.com/example/app/issues/1":                    assess.Unofficial,
		"https://github.com/example/app/commit/abc":                  assess.Unofficial, // could be from anyone's fork
		"https://github.com/someone/app/security/advisories/GHSA-x":  assess.Unofficial,
		"https://medium.com/@example/other":                          assess.Unofficial,
		"https://discourse.example.com/t/2":                          assess.Unofficial,
		"https://plain.example.com/2":                                assess.Unofficial,
		"https://access.redhat.com/security/cve/CVE-2031-1000":       assess.Distribution,
		"https://access.redhat.com/discussions/1":                    assess.Unofficial,
		"https://bugzilla.redhat.com/show_bug.cgi?id=1":              assess.Unofficial,
		"https://bugs.debian.org/1":                                  assess.Unofficial,
		"https://security-tracker.debian.org/tracker/CVE-2031-1000":  assess.Distribution,
		"https://www.cisa.gov/news-events/alerts/1":                  assess.Government,
		"https://notcisa.gov.example/1":                              assess.Unofficial,
		"https://www.wiz.io/blog/1":                                  assess.Research,
		"https://blog.example.net/access.redhat.com/security-advice": assess.Unofficial,
	} {
		if _, got := vendors.sourceOf(address); got != want {
			t.Errorf("%s: got %s, want %s", address, got, want)
		}
	}
}

func changes(t *testing.T, records ...string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, r := range records {
		f := strings.Split(r, "|") // number, state, updated, title
		w, err := z.Create("deltaCves/" + f[0] + ".json")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(w, `{"cveMetadata":{"cveId":%q,"state":%q,"dateUpdated":%q},"containers":{"cna":{"title":%q}}}`, f[0], f[1], f[2], f[3])
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// F6: after time off, everything since is there once, in its latest form.
func TestCatchesUp(t *testing.T) {
	const base = "https://github.com/CVEProject/cvelistV5/releases/download/"
	now := time.Date(2031, 1, 4, 9, 20, 0, 0, time.UTC)
	since := time.Date(2031, 1, 1, 12, 0, 0, 0, time.UTC)
	pages := map[string]string{
		base + "cve_2031-01-01_at_end_of_day/2031-01-01_delta_CVEs_at_end_of_day.zip": changes(t,
			"CVE-2031-1001|PUBLISHED|2031-01-01T08:00:00Z|before it stopped", "CVE-2031-1002|PUBLISHED|2031-01-01T13:00:00Z|first", "CVE-2031-1003|PUBLISHED|2031-01-01T13:00:00.000Z|soon withdrawn"),
		base + "cve_2031-01-02_at_end_of_day/2031-01-02_delta_CVEs_at_end_of_day.zip": changes(t,
			"CVE-2031-1002|PUBLISHED|2031-01-02T13:00:00Z|changed", "CVE-2031-1003|REJECTED|2031-01-02T13:00:00Z|withdrawn"),
		base + "cve_2031-01-03_2200Z/2031-01-03_delta_CVEs_at_2200Z.zip": changes(t, "CVE-2031-1004|PUBLISHED|2031-01-03T13:00:00Z|the day's last set is late"),
		base + "cve_2031-01-04_0800Z/2031-01-04_delta_CVEs_at_0800Z.zip": changes(t, "CVE-2031-1005|PUBLISHED|2031-01-04T08:00:00Z|this morning"),
	}
	b, _ := builder(t, pages)
	read := func() (got []string, err error) {
		err = b.Web.Changes(context.Background(), since, now, func(r cve.Record) {
			got = append(got, r.CVEMetadata.CVEID+" "+r.Containers.CNA.Title)
		})
		slices.Sort(got)
		return got, err
	}
	got, err := read()
	want := []string{"CVE-2031-1002 changed", "CVE-2031-1004 the day's last set is late", "CVE-2031-1005 this morning"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v", got, err)
	}

	delete(pages, base+"cve_2031-01-02_at_end_of_day/2031-01-02_delta_CVEs_at_end_of_day.zip")
	b, _ = builder(t, pages)
	if _, err := read(); err == nil || !strings.Contains(err.Error(), "2031-01-02") {
		t.Errorf("a missing day went unnoticed: %v", err)
	}
}

// A break in the network doesn't end a check when waiting a little or an old copy will do.
func TestABreakInTheNetwork(t *testing.T) {
	const day = "https://github.com/CVEProject/cvelistV5/releases/download/cve_2031-01-01_at_end_of_day/2031-01-01_delta_CVEs_at_end_of_day.zip"
	const today = "https://github.com/CVEProject/cvelistV5/releases/download/cve_2031-01-02_0900Z/2031-01-02_delta_CVEs_at_0900Z.zip"
	since, now := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2031, 1, 2, 9, 20, 0, 0, time.UTC)
	old, fresh := changes(t, "CVE-2031-1001|PUBLISHED|2031-01-01T08:00:00Z|x"), changes(t, "CVE-2031-1002|PUBLISHED|2031-01-02T08:00:00Z|y")
	b, s := builder(t, map[string]string{day: old, today: fresh})
	read := func() (n int, err error) {
		err = b.Web.Changes(context.Background(), since, now, func(cve.Record) { n++ })
		return n, err
	}
	if n, err := read(); n != 2 || err != nil {
		t.Fatalf("got %d, %v", n, err)
	}
	b.Web.Fresh = time.Nanosecond // every copy is old now
	s.pages[day] = "down"
	if n, err := read(); n != 2 || err != nil {
		t.Errorf("a day that's over: got %d, %v", n, err)
	}
	s.pages[today] = "down"
	if _, err := read(); err == nil {
		t.Error("an old copy of today was taken for all of it")
	}
	b.Web.Waits = []time.Duration{time.Millisecond, 300 * time.Millisecond}
	time.AfterFunc(100*time.Millisecond, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pages[today] = fresh
	})
	if n, err := read(); n != 2 || err != nil {
		t.Errorf("once it's back: got %d, %v", n, err)
	}
}
