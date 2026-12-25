package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

func TestWhatIsToldAboutASetting(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	ctx := t.Context()
	joined := func(name, code string) {
		if err := s.Store.Invite(ctx, name, code, noon, noon.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Store.Join(ctx, code, "key "+name, noon); err != nil {
			t.Fatal(err)
		}
	}
	joined("shop", "a")
	joined("web1", "b")
	runs := func(image, key string) collect.Inventory {
		c := collect.Inventory{Name: "default/web, container nginx", Image: key, Context: []assess.Fact{{Kind: "os", Text: "debian 13, in container image " + image}}}
		b, err := json.Marshal(Containers{Containers: []collect.Inventory{c}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Store.Report(ctx, store.Report{Collector: "shop", At: clock, Kind: store.KindCluster, Containers: string(b)}); err != nil {
			t.Fatal(err)
		}
		c.Name = "shop: " + c.Name
		return c
	}
	now := runs("nginx:1.28.0", "aa")
	if err := s.Store.Report(ctx, store.Report{Collector: "web1", At: clock, Machine: "@@end\n"}); err != nil {
		t.Fatal(err)
	}

	good := ToldSetting{System: now.Name, Setting: "nginx listen", Image: "nginx:1.28.0", Fact: "nginx's settings have: listen 443 ssl; password=hunter2"}
	for want, change := range map[string]func(*ToldSetting){
		"could hold a password":              func(t *ToldSetting) { t.Setting = "nginx ssl_password_file" },
		"can't read the settings":            func(t *ToldSetting) { t.Setting = "vault listen" },
		"missing or too long":                func(t *ToldSetting) { t.Fact = strings.Repeat("x", 9<<10) },
		"isn't a container in a cluster":     func(t *ToldSetting) { t.System = "web1" },
		"no cluster called other":            func(t *ToldSetting) { t.System = "other: default/web, container nginx" },
		"no cluster called web1":             func(t *ToldSetting) { t.System = "web1: default/web, container nginx" },
		"isn't in shop's latest report":      func(t *ToldSetting) { t.System = "shop: default/api, container nginx" },
		"but nginx:1.30.2 where the setting": func(t *ToldSetting) { t.Image = "nginx:1.30.2" },
	} {
		in := good
		change(&in)
		if err := s.keep(ctx, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", in, err, want)
		}
	}

	r := Reader{Store: s.Store, Now: s.Now}
	told := func(c collect.Inventory) string {
		f, _ := r.Told(ctx, triage.Found{Inventory: c}, collect.Setting{Program: "nginx", Name: "listen"})
		return f.Text
	}
	if told(now) != "" {
		t.Error("a refused answer was kept")
	}
	if err := s.Store.SetState(ctx, SettingsRead, noon.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := s.keep(ctx, good); err != nil {
		t.Fatal(err)
	}
	if got := told(now); !strings.Contains(got, "listen 443 ssl") || strings.Contains(got, "hunter2") {
		t.Errorf("kept %q", got)
	}
	if at, _ := s.Store.State(ctx, SettingsRead); at != "" {
		t.Error("the next run won't look at it")
	}
	if told(runs("nginx:1.28.0", "bb")) != "" || told(runs("nginx:1.30.2", "aa")) != "" {
		t.Error("it still counts for another image")
	}

	// a week later it's gone and the verdicts that rest on it are looked at again
	if err := s.Store.SetState(ctx, SettingsRead, noon.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	clock = noon.Add(ToldFor - time.Minute)
	if err := r.EndTold(ctx); err != nil || told(now) == "" {
		t.Errorf("it ended too early: %v", err)
	}
	clock = noon.Add(ToldFor)
	if told(now) != "" {
		t.Error("it counts for more than a week")
	}
	if err := r.EndTold(ctx); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.Store.State(ctx, SettingsRead); at != "" {
		t.Error("the run after it ended doesn't look again")
	}
}
