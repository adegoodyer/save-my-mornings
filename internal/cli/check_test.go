package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

var noon = time.Date(2031, 1, 10, 12, 0, 0, 0, time.UTC)

const threeSystems = "profiles: {home: {systems: [{name: web, machine: web}, {name: lab, cluster: lab}]}}\n"

// kept makes a home with what earlier checks found.
func kept(t *testing.T, fill func(context.Context, *store.Store)) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("SMM_CONFIG", filepath.Join(dir, "config.yaml"))
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(threeSystems), 0o600); err != nil {
		t.Fatal(err)
	}
	if fill == nil {
		return
	}
	st, err := store.Open(filepath.Join(dir, "smm", "home"))
	if err != nil {
		t.Fatal(err)
	}
	fill(t.Context(), st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func typed(t *testing.T, at time.Time, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = Run(t.Context(), &App{Out: &out, Err: &errs, Version: "1.2.3", Now: func() time.Time { return at }}, args)
	return code, out.String(), errs.String()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// found fills a store with one of everything.
func found(t *testing.T) func(context.Context, *store.Store) {
	return func(ctx context.Context, st *store.Store) {
		save := func(id, title, system, software string, v assess.Verdict, u assess.Urgency, reason string) {
			_, err := st.Save(ctx, store.CVE{ID: id, Title: title, Published: "2031-01-09", Exploit: assess.NoneKnown},
				[]store.Verdict{{System: system, Source: "web", Verdict: v, Urgency: u, Software: software, Packages: software + " 1", Detail: []byte(`{"reason":"` + reason + `","fix":"upgrade to 2"}`)}}, noon)
			must(t, err)
		}
		save("CVE-2031-1001", "Takeover in nginx", "web", "nginx", assess.Affected, assess.Urgent, "It's open to the internet.")
		save("CVE-2031-1002", "Another | one", "web", "nginx", assess.NotSure, assess.Soon, "One upgrade fixes both.")
		save("CVE-2031-1003", "Leak in curl", "lab: shop/web, container web", "curl", assess.NotSure, assess.Soon, "Can't tell.")
		save("CVE-2031-1004", "Crash in vim", "web", "vim", assess.Affected, assess.Later, "It only crashes.")
		save("CVE-2031-1005", "Old one", "web", "bash", assess.NotAffected, assess.Fine, "It's fixed.")
		run, err := st.Start(ctx, noon, noon.Add(-24*time.Hour))
		must(t, err)
		must(t, st.Finish(store.Run{ID: run, Finished: noon, Since: noon.Add(-24 * time.Hour), Systems: 4, Unseen: []string{"lab: a/b, container b: there's no package list for image x"}, Kernels: []string{"Linux 6.1 on web: 2 of the 9 kernel faults published or updated since 9 January aren't known to be fixed"}}))
	}
}

func TestStatus(t *testing.T) {
	kept(t, found(t))
	code, out, errs := typed(t, noon.Add(2*time.Hour), "status")
	if code != ExitAction || errs != "" {
		t.Errorf("exit %d: %s", code, errs)
	}
	for _, want := range []string{
		"1 urgent, 1 soon\n", "✗  nginx  affected, urgent\n   web\n   2 CVEs: CVE-2031-1001, CVE-2031-1002\n", "Fix: upgrade to 2",
		"?  curl  inconclusive\n   lab: shop/web\n   CVE-2031-1003: Leak in curl\n", "1 more can wait", "Linux 6.1 on web", "!  lab: a/b  not checked", "Checked 2 hours ago: 3 of 4 systems",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "vim") || strings.Contains(out, "bash") || strings.Index(out, "nginx") > strings.Index(out, "curl") {
		t.Errorf("got:\n%s", out)
	}
	if _, out, _ := typed(t, noon, "status", "--all"); !strings.Contains(out, "vim") {
		t.Errorf("with --all:\n%s", out)
	}
}

// UAT 1.12: a long list is no reason to wait.
func TestStatusIsQuick(t *testing.T) {
	kept(t, func(ctx context.Context, st *store.Store) {
		for n := range 400 {
			var all []store.Verdict
			for s := range 10 {
				all = append(all, store.Verdict{System: fmt.Sprint("system-", s), Source: "web", Verdict: assess.NotSure, Urgency: assess.Soon, Software: fmt.Sprint("software-", n%50), Detail: []byte(`{"reason":"r"}`)})
			}
			_, err := st.Save(ctx, store.CVE{ID: fmt.Sprint("CVE-2031-", 1000+n), Title: "x", Published: "2031-01-09"}, all, noon)
			must(t, err)
		}
		run, err := st.Start(ctx, noon, noon)
		must(t, err)
		must(t, st.Finish(store.Run{ID: run, Finished: noon, Since: noon, Systems: 10}))
	})
	start := time.Now()
	_, out, _ := typed(t, noon, "status")
	limit := time.Second
	if race {
		limit = 20 * time.Second // the detector, not smm, is what's slow then. go test without -race checks the second
	}
	if took := time.Since(start); took > limit || !strings.Contains(out, "10 of 10 systems") {
		t.Errorf("it took %s:\n%.300s", took, out)
	}
}

func TestStatusWithNothingOpen(t *testing.T) {
	quiet := func(pending bool) func(context.Context, *store.Store) {
		return func(ctx context.Context, st *store.Store) {
			run, err := st.Start(ctx, noon, noon)
			must(t, err)
			must(t, st.Finish(store.Run{ID: run, Finished: noon, Since: noon, Systems: 2}))
			if pending {
				must(t, st.Pend(ctx, "CVE-2031-1009", "the limit of 500 Claude calls a day is used up", noon))
			}
		}
	}
	kept(t, quiet(false))
	if code, out, _ := typed(t, noon.Add(time.Hour), "status"); code != ExitOK || !strings.Contains(out, "Nothing needs you") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	// what was true three days ago isn't good news today
	if code, out, _ := typed(t, noon.Add(72*time.Hour), "status"); code != ExitError || !strings.Contains(out, "out of date") {
		t.Errorf("old: exit %d:\n%s", code, out)
	}
	t.Setenv("SMM_FRESH_FOR_CHECKS", "100h")
	if code, out, _ := typed(t, noon.Add(72*time.Hour), "status"); code != ExitOK || strings.Contains(out, "out of date") {
		t.Errorf("with a longer fresh_for.checks: exit %d:\n%s", code, out)
	}
	kept(t, quiet(true))
	if code, out, _ := typed(t, noon.Add(time.Hour), "status"); code != ExitError || !strings.Contains(out, "1 may affect you but weren't assessed") || !strings.Contains(out, "CVE-2031-1009") {
		t.Errorf("waiting: exit %d:\n%s", code, out)
	}
	kept(t, nil)
	if code, _, errs := typed(t, noon, "status"); code != ExitError || !strings.Contains(errs, "nothing has been checked yet") {
		t.Errorf("never checked: exit %d, %s", code, errs)
	}
}

// A check that failed says nothing about your systems, so what's shown is from the one before.
func TestStatusAfterAFailedCheck(t *testing.T) {
	fails := func(ctx context.Context, st *store.Store) {
		run, err := st.Start(ctx, noon.Add(time.Hour), noon)
		must(t, err)
		must(t, st.Finish(store.Run{ID: run, Finished: noon.Add(time.Hour), Since: noon, Error: "the CVE list couldn't be read: i/o timeout"}))
	}
	kept(t, func(ctx context.Context, st *store.Store) { found(t)(ctx, st); fails(ctx, st) })
	code, out, _ := typed(t, noon.Add(3*time.Hour), "status")
	for _, want := range []string{"1 urgent, 1 soon", "Checked 3 hours ago: 3 of 4 systems", "The last check failed 2 hours ago", "the CVE list couldn't be read: i/o timeout"} {
		if code != ExitAction || !strings.Contains(out, want) {
			t.Errorf("exit %d, no %q in:\n%s", code, want, out)
		}
	}
	if _, out, _ := typed(t, noon.Add(3*time.Hour), "status", "--json"); !strings.Contains(out, `"last_check_failed"`) {
		t.Errorf("JSON:\n%s", out)
	}
	if _, out, _ := typed(t, noon.Add(3*time.Hour), "status", "--markdown"); !strings.Contains(out, "The last check failed on 2031-01-10 13:00 UTC") {
		t.Errorf("Markdown:\n%s", out)
	}

	kept(t, func(ctx context.Context, st *store.Store) {
		run, err := st.Start(ctx, noon, noon)
		must(t, err)
		must(t, st.Finish(store.Run{ID: run, Finished: noon, Since: noon, Systems: 2}))
		fails(ctx, st)
	})
	if code, out, _ := typed(t, noon.Add(2*time.Hour), "status"); code != ExitError || !strings.Contains(out, "The last check failed") {
		t.Errorf("with nothing open, exit code 0 would say that all is well: exit %d\n%s", code, out)
	}
	kept(t, fails)
	if code, out, errs := typed(t, noon.Add(2*time.Hour), "status"); code != ExitError || out != "" || !strings.Contains(errs, "nothing has been checked yet, as the last try failed: the CVE list") {
		t.Errorf("when none has worked: exit %d, %s%s", code, out, errs)
	}
}

func TestFormats(t *testing.T) {
	kept(t, found(t))
	_, out, _ := typed(t, noon, "status", "--json")
	var s Summary
	if err := json.Unmarshal([]byte(out), &s); err != nil || len(s.Open) != 3 || s.Open[0].Software != "nginx" || s.Closed != 1 {
		t.Errorf("JSON: %v, %+v", err, s)
	}
	_, out, _ = typed(t, noon, "status", "--markdown")
	if !strings.Contains(out, "| nginx | affected | urgent | web | CVE-2031-1001, CVE-2031-1002 | upgrade to 2 |") {
		t.Errorf("Markdown:\n%s", out)
	}
	_, out, _ = typed(t, noon, "status", "--sarif")
	var r struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID, Level string
				Message       struct{ Text string }
				Locations     []struct {
					LogicalLocations []struct{ FullyQualifiedName string }
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Version != "2.1.0" || len(r.Runs[0].Tool.Driver.Rules) != 4 || r.Runs[0].Results[0].Level != "error" || r.Runs[0].Results[0].Locations[0].LogicalLocations[0].FullyQualifiedName != "web/nginx" {
		t.Errorf("SARIF: %v\n%s", err, out)
	}
	if code, _, errs := typed(t, noon, "status", "--json", "--sarif"); code != ExitError || errs == "" {
		t.Errorf("two at once: exit %d", code)
	}
}

func TestHistory(t *testing.T) {
	kept(t, func(ctx context.Context, st *store.Store) {
		found(t)(ctx, st)
		_, err := st.Save(ctx, store.CVE{ID: "CVE-2031-1001", Title: "Takeover in nginx", Published: "2031-01-09"},
			[]store.Verdict{{System: "web", Source: "web", Verdict: assess.NotAffected, Software: "nginx", Packages: "nginx 2", Detail: []byte(`{"reason":"nginx 2 has the fix."}`)}}, noon.Add(5*time.Hour))
		must(t, err)
	})
	_, out, _ := typed(t, noon, "history")
	if strings.Count(out, "CVE-") != 5 || !strings.Contains(out, "nginx: Takeover in nginx") {
		t.Errorf("got:\n%s", out)
	}
	_, out, _ = typed(t, noon, "history", "cve-2031-1001")
	first, then := strings.Index(out, "affected  web"), strings.Index(out, "not affected  web")
	if !strings.Contains(out, "2031-01-09        published") || first < 0 || then < first || !strings.Contains(out, "nginx 2 has the fix.") {
		t.Errorf("got:\n%s", out)
	}
	if code, _, errs := typed(t, noon, "history", "CVE-2020-1"); code != ExitError || !strings.Contains(errs, "hasn't come up") {
		t.Errorf("exit %d, %s", code, errs)
	}
}

func TestCheckNeedsSystems(t *testing.T) {
	t.Setenv("SMM_CONFIG", filepath.Join(t.TempDir(), "none.yaml"))
	for _, c := range []string{"check", "status", "history"} {
		if code, out, errs := typed(t, noon, c); code != ExitError || out != "" || !strings.Contains(errs, "nothing to check yet") {
			t.Errorf("%s: exit %d, %s", c, code, errs)
		}
	}
	kept(t, nil)
	if code, _, errs := typed(t, noon, "check", "--since", "yesterday"); code != ExitError || !strings.Contains(errs, "such as 7d") {
		t.Errorf("exit %d, %s", code, errs)
	}
}

func TestHistoryWithItsEvidence(t *testing.T) {
	kept(t, func(ctx context.Context, st *store.Store) {
		for i, d := range []string{`{"reason":"old","verdict":"affected","evidence":[{"from":"package","text":"nginx 1"}]}`,
			`{"reason":"It can't tell.","verdict":"not_sure","urgency":"soon","fix":"Upgrade to 2.","check":"process_running nginx","evidence":[{"about":"used","from":"setting","text":"http3 off"},{"about":"used","from":"cve-record (vendor)","text":"only with HTTP/3"}]}`} {
			_, err := st.Save(ctx, store.CVE{ID: "CVE-2031-1001", Title: "Takeover", Published: "2031-01-09", Exploit: assess.Likely}, []store.Verdict{
				{System: "web", Source: "web", Verdict: []assess.Verdict{assess.Affected, assess.NotSure}[i], Software: "nginx", Detail: []byte(d)},
				{System: "copy", Source: "web", Verdict: assess.Affected, Software: "nginx", Detail: []byte(`{"reason":"the same as web","verdict":"affected","like":"web"}`)},
			}, noon.Add(time.Duration(i)*time.Hour))
			must(t, err)
		}
	})
	_, plain, _ := typed(t, noon, "history", "CVE-2031-1001")
	_, out, _ := typed(t, noon, "history", "CVE-2031-1001", "--evidence")
	if strings.Contains(plain, "rest on") || !strings.HasPrefix(out, plain) || !strings.Contains(out, "\nExploit: likely\n") {
		t.Errorf("without it:\n%s\nwith it:\n%s", plain, out)
	}
	_, rest, _ := strings.Cut(out, "rest on\n")
	if want := "web  inconclusive, soon\n   Fix: Upgrade to 2.\n   To settle it: see if this is running: nginx\n   · setting: “http3 off”\n   · cve-record (vendor): “only with HTTP/3”\n"; rest != want {
		t.Errorf("got:\n%s\nwant:\n%s", rest, want)
	}
}

func TestStatusNamesExploits(t *testing.T) {
	kept(t, func(ctx context.Context, st *store.Store) {
		for id, e := range map[string]assess.Exploit{"CVE-2031-1": assess.Confirmed, "CVE-2031-2": assess.Likely, "CVE-2031-3": assess.Claimed, "CVE-2031-4": assess.NoneKnown} {
			_, err := st.Save(ctx, store.CVE{ID: id, Title: "x", Published: "2031-01-09", Exploit: e},
				[]store.Verdict{{System: "web", Source: "web", Verdict: assess.Affected, Urgency: assess.Urgent, Software: "nginx", Detail: []byte(`{"reason":"r"}`)}}, noon)
			must(t, err)
		}
		run, err := st.Start(ctx, noon, noon)
		must(t, err)
		must(t, st.Finish(store.Run{ID: run, Finished: noon, Since: noon, Systems: 1}))
	})
	_, out, _ := typed(t, noon, "status")
	if !strings.Contains(out, "   Exploit confirmed: CVE-2031-1\n   Exploit likely: CVE-2031-2\n   r\n") || strings.Contains(out, "Exploit claimed") || strings.Contains(out, "Exploit none") {
		t.Errorf("got:\n%s", out)
	}
}
