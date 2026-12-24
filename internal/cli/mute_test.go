package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

func TestMute(t *testing.T) {
	kept(t, found(t))
	run := func(want int, args ...string) string {
		t.Helper()
		code, out, errs := typed(t, noon, args...)
		if code != want {
			t.Errorf("%v: exit %d:\n%s%s", args, code, out, errs)
		}
		return out + errs
	}
	has := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("no %q in:\n%s", w, out)
			}
		}
	}
	has(run(ExitOK, "mute", "cve-2031-1001", "--for", "14d", "--reason", "turned off"), "nginx on web: CVE-2031-1001", "Muted until 24 January 2031, unless a fix comes out or it gets worse")
	out := run(ExitAction, "status")
	has(out, "0 urgent, 2 soon", "CVE-2031-1002", "1 muted: smm status --all")
	if strings.Contains(out, "CVE-2031-1001") {
		t.Errorf("it's still there:\n%s", out)
	}
	has(run(ExitAction, "status", "--all"), "Muted: nginx on web until 24 January 2031: CVE-2031-1001. turned off")

	// by software, whatever the case, it covers all that's open in it
	has(run(ExitOK, "mute", "Nginx", "web"), "CVE-2031-1001, CVE-2031-1002", "10 April 2031")
	run(ExitOK, "mute", "curl")
	has(run(ExitOK, "status"), "Nothing needs you", "3 muted", "1 more can wait")

	var s Summary
	if err := json.Unmarshal([]byte(run(ExitOK, "status", "--json")), &s); err != nil || len(s.Muted) != 2 || len(s.Open) != 1 || len(s.Muted[0].CVEs)+len(s.Muted[1].CVEs) != 3 {
		t.Errorf("JSON: %v, %+v", err, s)
	}
	has(run(ExitOK, "status", "--markdown"), "## Muted\n\n- nginx on web until 10 April 2031")
	out = run(ExitOK, "status", "--sarif")
	if strings.Count(out, `"suppressions"`) != 3 || strings.Count(out, `"ruleId"`) != 4 {
		t.Errorf("SARIF has to say that they're muted, as one that's missing is taken for fixed:\n%s", out)
	}

	has(run(ExitOK, "unmute", "nginx"), "shown again")
	has(run(ExitAction, "status"), "1 urgent", "1 muted")
	has(run(ExitError, "unmute", "nginx"), "nothing that's muted matches nginx")
	code, out, _ := typed(t, noon.Add(91*24*time.Hour), "status")
	if code != ExitAction || !strings.Contains(out, "It was muted, but the time you set is up") || strings.Contains(out, "1 muted") {
		t.Errorf("after 91 days: exit %d\n%s", code, out)
	}
}

// The name of one container works too, in full or as status shows it.
func TestMuteOneContainer(t *testing.T) {
	for _, name := range []string{"lab: shop/web", "lab: shop/web, container web"} {
		kept(t, func(ctx context.Context, st *store.Store) {
			found(t)(ctx, st)
			_, err := st.Save(ctx, store.CVE{ID: "CVE-2031-1003", Title: "Leak in curl", Published: "2031-01-09"},
				[]store.Verdict{{System: "lab: shop/db, container db", Source: "lab", Verdict: assess.NotSure, Urgency: assess.Soon, Software: "curl", Packages: "curl 1", Detail: []byte(`{"reason":"r"}`)}}, noon)
			must(t, err)
		})
		if code, out, errs := typed(t, noon, "mute", "curl", name); code != ExitOK || !strings.Contains(out, "curl on lab: shop/web: CVE-2031-1003") {
			t.Errorf("%s: exit %d, %s%s", name, code, out, errs)
		}
		if _, out, _ := typed(t, noon, "status"); !strings.Contains(out, "lab: shop/db") || strings.Contains(out, "lab: shop/web") {
			t.Errorf("%s: only that one should be muted:\n%s", name, out)
		}
		if code, _, errs := typed(t, noon, "unmute", "curl", name); code != ExitOK {
			t.Errorf("unmute %s: exit %d, %s", name, code, errs)
		}
	}
}

func TestMuteRefuses(t *testing.T) {
	kept(t, found(t))
	for want, args := range map[string][]string{
		"which CVE or software":                            {"mute"},
		"nothing that's open matches bash":                 {"mute", "bash"}, // not affected
		"nothing that's open matches CVE-2031-1001 on lab": {"mute", "CVE-2031-1001", "lab"},
		"moon isn't a system":                              {"mute", "nginx", "moon"},
		"that's too long. The latest is 10 April":          {"mute", "nginx", "--for", "91d"},
		"too long":                  {"mute", "nginx", "--until", "2032-01-01"},
		"has already been":          {"mute", "nginx", "--until", "2031-01-10"},
		"isn't a date such as":      {"mute", "nginx", "--until", "March"},
		"--for":                     {"mute", "nginx", "--for", "ages"},
		"none of the others can be": {"mute", "nginx", "--for", "1d", "--until", "2031-02-01"},
	} {
		if code, out, errs := typed(t, noon, args...); code != ExitError || out != "" || !strings.Contains(errs, want) {
			t.Errorf("%v: exit %d, %s%s", args, code, out, errs)
		}
	}
	if _, out, _ := typed(t, noon, "status"); strings.Contains(out, "muted") {
		t.Errorf("something was muted:\n%s", out)
	}
}

// What check shows is what's new. One that came back is, even when its verdict is the same.
func TestCheckSaysWhatCameBack(t *testing.T) {
	kept(t, func(ctx context.Context, st *store.Store) {
		found(t)(ctx, st)
		now, err := st.Current(ctx)
		must(t, err)
		at := map[string]store.Verdict{}
		for _, v := range now {
			at[v.CVE] = v
		}
		must(t, st.Mute(ctx, []store.Verdict{at["CVE-2031-1001"]}, noon.Add(time.Hour), "", noon))
		must(t, st.Mute(ctx, []store.Verdict{at["CVE-2031-1002"], at["CVE-2031-1003"]}, noon.Add(99*time.Hour), "", noon))
		see := func(changed []store.Verdict, hours int, open, muted string) {
			t.Helper()
			got, mutes, err := unmuted(ctx, st, changed, noon.Add(time.Duration(hours)*time.Hour))
			must(t, err)
			s := summary(store.Run{}, got, nil, mutes)
			var o, m []string
			for _, i := range s.Open {
				o = append(o, i.CVEs...)
			}
			for _, i := range s.Muted {
				m = append(m, i.CVEs...)
			}
			if strings.Join(o, " ") != open || strings.Join(m, " ") != muted {
				t.Errorf("after %d hours: open %v, muted %v", hours, o, m)
			}
		}
		see(nil, 0, "", "")
		see([]store.Verdict{at["CVE-2031-1003"]}, 0, "", "CVE-2031-1003") // changed, but not for the worse
		see(nil, 2, "CVE-2031-1001", "")
		see(nil, 3, "", "") // once is enough
		// a new fault in software that has a muted one
		changed, err := st.Save(ctx, store.CVE{ID: "CVE-2031-1010", Title: "New", Published: "2031-01-10"},
			[]store.Verdict{{System: "web", Source: "web", Verdict: assess.Affected, Urgency: assess.Soon, Software: "nginx", Packages: "nginx 1", Detail: []byte(`{}`)}}, noon)
		must(t, err)
		see(changed, 3, "CVE-2031-1010", "")
	})
}
