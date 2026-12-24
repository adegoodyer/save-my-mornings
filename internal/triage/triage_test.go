package triage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
	"github.com/adegoodyer/save-my-mornings/internal/match"
)

const id = "CVE-2031-1000"

// web answers for one CVE, so it has no news.
type web struct {
	News
	record   cve.Record
	fixes    []investigate.Fix
	listed   []string
	listsErr error
	missing  bool
}

func (w web) Number(_ context.Context, s string) (string, error) { return s, nil }
func (w web) Record(context.Context, string) (cve.Record, error) {
	if w.missing {
		return cve.Record{}, errors.New("not found")
	}
	return w.record, nil
}
func (w web) Build(context.Context, string) (investigate.CaseFile, error) {
	if w.missing {
		return investigate.CaseFile{}, errors.New(id + " isn't published")
	}
	return investigate.CaseFile{CVE: id, Record: w.record.Summary(), Exploit: assess.NoneKnown, Fixes: w.fixes}, nil
}
func (w web) Research(ctx context.Context, c *investigate.CaseFile) error {
	c.Exploit = assess.Claimed
	return ctx.Err()
}
func (w web) Linked(context.Context, string) ([]investigate.Notice, error) { return nil, nil }
func (w web) Advisories(context.Context, time.Time, time.Time, time.Time) ([]investigate.Notice, []string) {
	return nil, nil
}
func (w web) Standing(context.Context, string) (string, bool, error) { return "", false, nil }
func (w web) Lists(context.Context, cve.Record) ([]string, []match.Library, error) {
	return w.listed, nil, w.listsErr
}

type systems map[string][]Found

func (s systems) Read(_ context.Context, c config.System) ([]Found, []string, error) {
	if s[c.Name] == nil {
		return nil, nil, errors.New(c.Name + ": no route to host")
	}
	for i := range s[c.Name] {
		s[c.Name][i].From = c
	}
	return s[c.Name], nil, nil
}
func (s systems) Setting(_ context.Context, _ config.System, what collect.Setting) (assess.Fact, error) {
	return assess.Fact{Kind: "setting", Text: what.Program + "'s settings have: listen 443 ssl"}, nil
}

type shelf struct{ match.Book }

func (s *shelf) Load() (match.Book, error) {
	if s.Book == nil {
		s.Book = match.Book{}
	}
	return s.Book, nil
}
func (s *shelf) Save(b match.Book) error { s.Book = b; return nil }

// oracle stands in for Claude. It answers what a test tells it to. Questions about names get none.
type oracle struct {
	mu     sync.Mutex
	asked  []string
	answer func(evidence string) string
}

func (c *oracle) Ask(_ context.Context, _, _, input string) (json.RawMessage, error) {
	if strings.HasPrefix(input, "[") {
		var keys []string
		_ = json.Unmarshal([]byte(input), &keys)
		var out []map[string]any
		for _, k := range keys {
			out = append(out, map[string]any{"package": k, "same": []string{}, "part_of": []string{}})
		}
		b, _ := json.Marshal(map[string]any{"packages": out})
		return b, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, input)
	a := c.answer(input)
	if a == "" {
		return nil, errors.New("usage limit reached")
	}
	return json.RawMessage(a), nil
}

// says builds an answer that quotes the package, which is always in the evidence as E-something.
func says(verdict, check, name, input string) string {
	var in struct {
		Evidence []struct{ ID, About, From, Text string }
	}
	_ = json.Unmarshal([]byte(input), &in)
	present := map[string]any{"question": "present", "answer": "yes", "quotes": []any{}}
	for _, e := range in.Evidence {
		if e.From == "package" || e.From == "kernel" {
			present["quotes"] = []any{map[string]string{"evidence": e.ID, "text": strings.Fields(e.Text)[0]}}
		}
	}
	answers := []any{present}
	for _, q := range []string{"used", "attacker_input", "exposed"} {
		answers = append(answers, map[string]any{"question": q, "answer": "not_sure", "quotes": []any{}})
	}
	b, _ := json.Marshal(map[string]any{"verdict": verdict, "reason": "because", "attacker_gains": "control", "answers": answers, "next_check": check, "check_name": name, "fix": "upgrade"})
	return string(b)
}

// allClear says "not affected", quoting a kind of fact beside the vendor.
func allClear(kind, input string) string {
	var in struct {
		Evidence []struct{ ID, About, From, Text string }
	}
	_ = json.Unmarshal([]byte(input), &in)
	quotes := []any{}
	for _, e := range in.Evidence {
		if e.From == kind || e.About == "vulnerability" {
			quotes = append(quotes, map[string]string{"evidence": e.ID, "text": strings.Fields(e.Text)[0]})
		}
	}
	answers := []any{map[string]any{"question": "used", "answer": "no", "quotes": quotes}}
	for _, q := range []string{"present", "attacker_input", "exposed"} {
		answers = append(answers, map[string]any{"question": q, "answer": "not_sure", "quotes": []any{}})
	}
	b, _ := json.Marshal(map[string]any{"verdict": "not_affected", "reason": "it's off", "attacker_gains": "little", "answers": answers, "next_check": "none", "check_name": "", "fix": ""})
	return string(b)
}

func nginxRecord() cve.Record {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.DatePublished = id, "2031-01-01T10:00:00Z"
	r.Containers.CNA = cve.Container{Title: "Overflow in nginx", Affected: []cve.Affected{{Vendor: "F5", Product: "nginx"}}}
	return r
}

func inventory(name, os, version string) collect.Inventory {
	return collect.Inventory{Name: name, OS: os, Packages: []collect.Package{{Type: "deb", Name: "nginx", Version: version}},
		Context: []assess.Fact{{Kind: "os", Text: os + ", in container image acme/" + name + ":1"}}}
}

func pick(names ...string) []config.System {
	var out []config.System
	for _, n := range names {
		out = append(out, config.System{Name: n, Machine: n})
	}
	return out
}

func engine(w web, s systems, c *oracle) Engine {
	return Engine{Sources: w, Reader: s, Model: c, Names: &shelf{}, Parallel: 2, Say: func(string, ...any) {}}
}

func TestExplain(t *testing.T) {
	fixed := []investigate.Fix{{Release: "debian 13", Package: "nginx", Status: investigate.Fixed, Version: "1.26.3-3+deb13u2", From: investigate.Source{Name: "Debian", Trust: assess.Distribution}}}
	s := systems{
		"shop":   {{Inventory: inventory("shop", "debian 13", "1.26.3-3+deb13u1")}},
		"copies": {{Inventory: inventory("copy-1", "debian 13", "1.26.3-3+deb13u1")}, {Inventory: inventory("copy-2", "debian 13", "1.26.3-3+deb13u1")}},
		"fixed":  {{Inventory: inventory("fixed", "debian 13", "1.26.3-3+deb13u2")}},
		"blog":   {{Inventory: collect.Inventory{Name: "blog", OS: "debian 13", Packages: []collect.Package{{Type: "deb", Name: "curl", Version: "8"}}}}},
		"sealed": {{Inventory: collect.Inventory{Name: "sealed", Gaps: []string{"there's no package list for image x"}, Packages: []collect.Package{{Type: "container image", Name: "sealed"}}}}},
	}
	c := &oracle{answer: func(in string) string { return says("affected", "none", "", in) }}
	r, err := engine(web{record: nginxRecord(), fixes: fixed}, s, c).Explain(context.Background(), id, pick("shop", "copies", "fixed", "blog", "sealed", "gone"))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Verdicts) != 2 || r.Verdicts[0].Verdict != assess.Affected || len(r.Verdicts[0].Systems) != 3 || r.Verdicts[0].Evidence[0].From != "package" {
		t.Errorf("verdicts: %+v", r.Verdicts)
	}
	if v := r.Verdicts[1]; v.Verdict != assess.NotAffected || !v.Settled || !slices.Equal(v.Systems, []string{"fixed"}) {
		t.Errorf("settled: %+v", v)
	}
	if len(c.asked) != 1 {
		t.Errorf("three systems with the same facts took %d calls", len(c.asked))
	}
	if !slices.Equal(r.NotInstalled, []string{"blog"}) {
		t.Errorf("not installed: %q", r.NotInstalled)
	}
	// not finding it where nobody could look or on a system that's down, isn't good news
	if len(r.Unseen) != 2 || r.Unseen[0] != (Unseen{"gone", "no route to host"}) || r.Unseen[1].System != "sealed" || r.Total != 7 {
		t.Errorf("unseen: %+v of %d", r.Unseen, r.Total)
	}
	if r.Exploit != assess.Claimed {
		t.Errorf("the search wasn't waited for: %s", r.Exploit)
	}
}

// Code drops a CVE as fixed when it's checking thousands. Asked about one, it shows why.
func TestNothingIsDroppedQuietly(t *testing.T) {
	r := nginxRecord()
	r.Containers.CNA.Affected[0].Versions = []cve.Version{{Version: "0", Status: "affected", LessThan: "1.20.1"}}
	c := &oracle{answer: func(in string) string { return says("not_sure", "none", "", in) }}
	got, err := engine(web{record: r}, systems{"shop": {{Inventory: inventory("shop", "", "1.29.3")}}}, c).Explain(context.Background(), id, pick("shop"))
	if err != nil || len(got.Verdicts) != 1 {
		t.Errorf("got %+v, %v", got.Verdicts, err)
	}
}

func TestWhatCantBeAssessedIsntSafe(t *testing.T) {
	c := &oracle{answer: func(string) string { return "" }}
	r, err := engine(web{record: nginxRecord(), listsErr: errors.New("timeout")}, systems{"shop": {{Inventory: inventory("shop", "debian 13", "1")}}}, c).Explain(context.Background(), id, pick("shop"))
	if err != nil || len(r.Unseen) != 1 || !strings.Contains(r.Unseen[0].Why, "usage limit") || len(r.NotInstalled) != 0 {
		t.Errorf("got %+v, %v", r, err)
	}
	if len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0], "timeout") {
		t.Errorf("gaps: %q", r.Gaps)
	}
}

// UAT N.11: nobody looked at the Windows machines, so that has to be said.
func TestWindowsIsntCovered(t *testing.T) {
	for product, want := range map[string]bool{"Windows SMB": true, "Windows 11 version 26H1": true, "Microsoft Windows Server 2022": true, ".NET 10.0 installed on Windows": false, "nginx": false} {
		r := nginxRecord()
		r.Containers.CNA.Affected = []cve.Affected{{Vendor: "Microsoft Corporation", Product: product}}
		got, err := engine(web{record: r}, systems{"shop": {{Inventory: inventory("shop", "debian 13", "1")}}}, &oracle{answer: func(in string) string { return says("affected", "none", "", in) }}).Explain(t.Context(), id, pick("shop"))
		if said := strings.Contains(strings.Join(got.Gaps, "; "), "about Windows, which smm can't check"); err != nil || said != want {
			t.Errorf("%s: gaps %q, %v", product, got.Gaps, err)
		}
	}
}

func TestNotPublished(t *testing.T) {
	_, err := engine(web{missing: true}, systems{}, &oracle{}).Explain(context.Background(), id, nil)
	if err == nil || !strings.Contains(err.Error(), "isn't published") {
		t.Errorf("got %v", err)
	}
}

func machine(t *testing.T) collect.Machine {
	t.Helper()
	sample, err := filepath.Abs("../collect/testdata/machine-ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(ssh, []byte("#!/bin/sh\ncat '"+sample+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := collect.Machines{SSH: ssh}.Remote(t.Context(), "web1")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// What was already read answers the next question, without asking anybody.
func TestChecksWhatItAlreadyKnows(t *testing.T) {
	m := machine(t)
	c := &oracle{answer: func(in string) string {
		if strings.Contains(in, "kernel module tls is") {
			return says("affected", "none", "", in)
		}
		return says("not_sure", "kernel_module", "tls", in)
	}}
	r, err := engine(web{record: nginxRecord()}, systems{"web1": {{Inventory: m.Inventory, Machine: &m}}}, c).Explain(context.Background(), id, pick("web1"))
	if err != nil || len(r.Verdicts) != 1 || r.Verdicts[0].Verdict != assess.Affected || len(c.asked) != 2 {
		t.Errorf("after %d questions: %+v, %v", len(c.asked), r.Verdicts, err)
	}
}

func TestAnswersThatGoNowhereEnd(t *testing.T) {
	m := machine(t)
	n := 0
	c := &oracle{answer: func(in string) string {
		n++
		return says("not_sure", "process_running", "p"+strings.Repeat("x", n), in)
	}}
	if _, err := engine(web{record: nginxRecord()}, systems{"web1": {{Inventory: m.Inventory, Machine: &m}}}, c).Explain(context.Background(), id, pick("web1")); err != nil || n > maxLooks+2 {
		t.Errorf("asked %d times, %v", n, err)
	}
	// a name that isn't one is never used
	c = &oracle{answer: func(in string) string { return says("not_sure", "process_running", "x; rm -rf /", in) }}
	r, _ := engine(web{record: nginxRecord()}, systems{"web1": {{Inventory: m.Inventory, Machine: &m}}}, c).Explain(context.Background(), id, pick("web1"))
	if len(c.asked) != 1 || len(r.Verdicts) != 1 {
		t.Errorf("asked %d times", len(c.asked))
	}
}

func TestLook(t *testing.T) {
	m := machine(t)
	c := &oracle{answer: func(in string) string {
		if strings.Contains(in, "listen 443 ssl") {
			return says("affected", "none", "", in)
		}
		return says("not_sure", "setting", "nginx listen", in)
	}}
	e := engine(web{record: nginxRecord()}, systems{"web1": {{Inventory: m.Inventory, Machine: &m}}}, c)
	r, err := e.Explain(context.Background(), id, pick("web1"))
	if err != nil || len(r.Verdicts) != 1 {
		t.Fatal(r, err)
	}
	v := r.Verdicts[0]
	if s, ok := v.CanLook(); !ok || s != (collect.Setting{Program: "nginx", Name: "listen"}) {
		t.Fatalf("it would look at %+v, %t", s, ok)
	}
	after, err := e.Look(context.Background(), v, r.Exploit)
	if err != nil || len(after) != 1 || after[0].Verdict != assess.Affected {
		t.Errorf("got %+v, %v", after, err)
	}
	r.Replace(v, after...)
	if len(r.Verdicts) != 1 || r.Verdicts[0].Verdict != assess.Affected {
		t.Errorf("the report still says %+v", r.Verdicts)
	}
	v.Check = "setting nginx ssl_password_file"
	v.group.checked = map[string]bool{}
	if _, ok := v.CanLook(); ok {
		t.Error("it would read a setting that could hold a password")
	}
}

func TestKernel(t *testing.T) {
	var r cve.Record
	r.CVEMetadata.CVEID, r.CVEMetadata.AssignerShortName = id, "Linux"
	r.Containers.CNA = cve.Container{Title: "tls: fix", Affected: []cve.Affected{{Vendor: "Linux", Product: "Linux", ProgramFiles: []string{"net/tls/tls_sw.c"},
		Versions: []cve.Version{{Version: "6.18.68", Status: "unaffected", LessThanOrEqual: "6.18.*", VersionType: "semver"}}}}}
	node := func(name, version string) Found {
		return Found{Inventory: collect.Inventory{Name: name, Kernel: &collect.Kernel{Version: version, Modules: map[string]collect.Use{"net/tls": collect.InUse}},
			Packages: []collect.Package{{Type: "kernel", Name: "linux", Version: version}}}}
	}
	c := &oracle{answer: func(in string) string { return says("affected", "none", "", in) }}
	got, err := engine(web{record: r}, systems{"lab": {node("old", "6.18.65"), node("new", "6.18.68"), {Inventory: inventory("pod", "debian 13", "1")}}}, c).Explain(context.Background(), id, pick("lab"))
	if err != nil || len(got.Verdicts) != 2 || got.Verdicts[0].Systems[0] != "old" || got.Verdicts[1].Systems[0] != "new" || !got.Verdicts[1].Settled {
		t.Fatalf("got %+v, %v", got.Verdicts, err)
	}
	if !got.Kernel || !slices.Equal(got.NotInstalled, []string{"pod"}) {
		t.Errorf("containers: %+v", got.NotInstalled)
	}
	for _, want := range []string{"own series is in 6.18.68", "net/tls: in use"} {
		if !strings.Contains(c.asked[0], want) {
			t.Errorf("it wasn't told %q", want)
		}
	}
}
