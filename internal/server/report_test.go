package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

func ubuntu(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../collect/testdata/machine-ubuntu.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// joined makes a collector and gives its key.
func joined(t *testing.T, s *Server, name string) string {
	t.Helper()
	h := s.Handler()
	_, body := call(t, h, "POST", "/api/v1/invites", s.Token, map[string]string{"name": name})
	_, body = call(t, h, "POST", "/collector/v1/join", "", map[string]string{"code": body["code"].(string)})
	key, _ := body["key"].(string)
	if key == "" {
		t.Fatalf("%s didn't join: %v", name, body)
	}
	return key
}

func TestACollectorReportsAndAnswers(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token, s.poll = strings.Repeat("t", 32), 10*time.Millisecond
	h := s.Handler()
	key := joined(t, s, "web")

	if code, _ := call(t, h, "POST", "/collector/v1/report", "smmk_nobody", map[string]string{"machine": ubuntu(t)}); code != http.StatusUnauthorized {
		t.Errorf("a report with a key nobody has: %d", code)
	}
	if code, body := call(t, h, "POST", "/collector/v1/report", key, map[string]string{"machine": "@@os\nhalf of it"}); code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "cut short") {
		t.Errorf("a report that was cut short: %d, %v", code, body)
	}
	if code, body := call(t, h, "POST", "/collector/v1/report", key, map[string]string{"machine": ubuntu(t), "version": "1.2.3"}); code != http.StatusOK {
		t.Fatalf("report: %d, %v", code, body)
	}
	r, err := s.Store.LatestReport(t.Context(), "web")
	if err != nil || r.Version != "1.2.3" || !r.At.Equal(noon) {
		t.Fatalf("the report kept: %+v, %v", r, err)
	}

	if code, body := call(t, h, "GET", "/collector/v1/questions?wait=0s", key, nil); code != http.StatusOK || len(body["questions"].([]any)) != 0 {
		t.Errorf("no questions: %d, %v", code, body)
	}
	// a held request answers as soon as there's a question
	go func() {
		time.Sleep(50 * time.Millisecond)
		_, _ = s.Store.Ask(context.Background(), "web", "nginx server_tokens", noon)
	}()
	began := time.Now()
	code, body := call(t, h, "GET", "/collector/v1/questions?wait=5s", key, nil)
	qs, _ := body["questions"].([]any)
	if code != http.StatusOK || len(qs) != 1 || time.Since(began) > 3*time.Second {
		t.Fatalf("held questions: %d, %v after %s", code, body, time.Since(began))
	}
	q := qs[0].(map[string]any)
	if q["setting"] != "nginx server_tokens" {
		t.Errorf("question: %v", q)
	}
	path := fmt.Sprintf("/collector/v1/answers/%.0f", q["id"].(float64))

	other := joined(t, s, "db")
	if code, _ := call(t, h, "POST", path, other, map[string]any{"fact": map[string]string{"Kind": "setting", "Text": "x"}}); code != http.StatusConflict {
		t.Errorf("another collector's answer: %d", code)
	}
	if code, _ := call(t, h, "POST", path, key, map[string]any{}); code != http.StatusBadRequest {
		t.Errorf("an answer with neither a fact nor an error: %d", code)
	}
	if code, body := call(t, h, "POST", path, key, map[string]any{"fact": map[string]string{"Kind": "setting", "Text": "server_tokens off;"}}); code != http.StatusOK {
		t.Fatalf("answer: %d, %v", code, body)
	}
	if code, _ := call(t, h, "POST", path, key, map[string]any{"error": "again"}); code != http.StatusConflict {
		t.Errorf("answered twice: %d", code)
	}

	if code, _ := call(t, h, "DELETE", "/api/v1/collectors/web", s.Token, nil); code != http.StatusOK {
		t.Fatal("remove")
	}
	if code, _ := call(t, h, "POST", "/collector/v1/report", key, map[string]string{"machine": ubuntu(t)}); code != http.StatusForbidden {
		t.Errorf("a report from a removed collector: %d", code)
	}
}

func TestTheReaderUsesReports(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	joined(t, s, "web")
	rd := Reader{Store: s.Store, Now: func() time.Time { return clock }, Wait: 300 * time.Millisecond, Poll: 10 * time.Millisecond}
	web := config.System{Name: "web", Collector: "web"}

	if _, _, err := rd.Read(t.Context(), web); err == nil || !strings.Contains(err.Error(), "hasn't reported yet") {
		t.Errorf("before a report: %v", err)
	}
	if err := s.Store.Report(t.Context(), store.Report{Collector: "web", At: noon, Machine: ubuntu(t)}); err != nil {
		t.Fatal(err)
	}
	found, _, err := rd.Read(t.Context(), web)
	if err != nil || len(found) != 1 || found[0].Name != "web" || found[0].Machine == nil || len(found[0].Packages) == 0 {
		t.Fatalf("read: %+v, %v", found, err)
	}
	clock = noon.Add(4 * 24 * time.Hour)
	if _, _, err := rd.Read(t.Context(), web); err == nil || !strings.Contains(err.Error(), "too long ago") {
		t.Errorf("a report four days old: %v", err)
	}

	nginx := collect.Setting{Program: "nginx", Name: "server_tokens"}
	if _, err := rd.Setting(t.Context(), web, nginx); err == nil || !strings.Contains(err.Error(), "didn't answer within") {
		t.Errorf("nobody answers: %v", err)
	}
	go func() {
		for {
			// the question that nobody answered is still there, so answer the newest
			qs, _ := s.Store.Waiting(context.Background(), "web", time.Time{})
			if len(qs) == 2 {
				_ = s.Store.Answer(context.Background(), "web", qs[1].ID, `{"Kind":"setting","Text":"server_tokens off;"}`, "", noon)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	rd.Wait = 5 * time.Second
	f, err := rd.Setting(t.Context(), web, nginx)
	if err != nil || f.Text != "server_tokens off;" {
		t.Errorf("answered: %+v, %v", f, err)
	}
}

func TestEachRunChecksWhatCollectorsReported(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	for _, name := range []string{"web", "db", "quiet"} {
		joined(t, s, name)
	}
	for _, name := range []string{"web", "db"} {
		if err := s.Store.Report(t.Context(), store.Report{Collector: name, At: noon, Machine: ubuntu(t)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Store.Remove(t.Context(), "db", noon); err != nil {
		t.Fatal(err)
	}
	var got []config.System
	s.Check = func(_ context.Context, systems []config.System) (store.Run, error) {
		got = systems
		return store.Run{ID: 7, Started: noon, Finished: noon.Add(time.Minute)}, nil
	}
	r, err := s.Once(t.Context())
	if err != nil || r.ID != 7 {
		t.Fatalf("run: %+v, %v", r, err)
	}
	if len(got) != 1 || got[0].Name != "web" || got[0].Collector != "web" {
		t.Errorf("only collectors that reported and weren't removed are checked: %+v", got)
	}
	if s.lastRun().ID != 7 {
		t.Errorf("the run isn't remembered: %+v", s.lastRun())
	}
}

func TestTheLatestRunSaysHowManyQuestions(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	id, err := s.Store.Start(t.Context(), noon, noon.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Store.Call(t.Context(), id, 0, noon); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Store.Finish(store.Run{ID: id, Started: noon, Since: noon.Add(-time.Hour), Finished: noon.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, s.Handler(), "GET", "/api/v1/runs/latest", s.Token, nil)
	if code != http.StatusOK || body["questions_to_claude"] != 2.0 || body["questions_in_a_day"] != 2.0 {
		t.Errorf("latest: %d, %v", code, body)
	}
}

// worker answers its health check with whatever version a test sets.
type worker struct {
	mu      sync.Mutex
	version string
}

func (w *worker) ServeHTTP(rw http.ResponseWriter, _ *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	reply(rw, http.StatusOK, map[string]any{"ok": true, "version": w.version})
}

func (w *worker) set(v string) { w.mu.Lock(); w.version = v; w.mu.Unlock() }

func TestTheFirstRunWaitsForWorkersOnTheSameVersion(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.poll = 10 * time.Millisecond
	old := &worker{version: "1.2.2"}
	srv := httptest.NewServer(old)
	t.Cleanup(srv.Close)
	s.Investigator = &Remote{URL: srv.URL, Client: srv.Client()}
	s.Assessor = &Remote{URL: srv.URL, Client: srv.Client()}

	s.WorkersFor = 5 * time.Second
	go func() { time.Sleep(200 * time.Millisecond); old.set("1.2.3") }()
	began := time.Now()
	s.waitForWorkers(t.Context())
	if waited := time.Since(began); waited < 150*time.Millisecond || waited > 3*time.Second {
		t.Errorf("it should wait until the workers run 1.2.3, but waited %s", waited)
	}

	old.set("1.2.2")
	s.WorkersFor = 100 * time.Millisecond
	began = time.Now()
	s.waitForWorkers(t.Context())
	if waited := time.Since(began); waited > 2*time.Second {
		t.Errorf("it should go ahead once WorkersFor has passed, but waited %s", waited)
	}
}

func TestAlertsAfterEachRunAndTheirTest(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	h := s.Handler()
	if code, _ := call(t, h, "POST", "/api/v1/alerts/test", s.Token, nil); code != http.StatusServiceUnavailable {
		t.Errorf("a test without Slack: %d", code)
	}
	var mu sync.Mutex
	tests, alerts := 0, make(chan struct{}, 4)
	s.TestAlert = func(context.Context) error { mu.Lock(); tests++; mu.Unlock(); return nil }
	s.Alert = func(context.Context) error { alerts <- struct{}{}; return nil }
	if code, _ := call(t, h, "POST", "/api/v1/alerts/test", s.Token, nil); code != http.StatusOK || tests != 1 {
		t.Errorf("a test: %d, sent %d", code, tests)
	}
	if code, _ := call(t, h, "POST", "/api/v1/alerts/test", "", nil); code != http.StatusUnauthorized {
		t.Errorf("a test without the token: %d", code)
	}
	s.TestAlert = func(context.Context) error { return fmt.Errorf("slack answered 403 Forbidden: invalid_token") }
	if code, body := call(t, h, "POST", "/api/v1/alerts/test", s.Token, nil); code != http.StatusBadGateway || !strings.Contains(body["error"].(string), "invalid_token") {
		t.Errorf("a failed test: %d, %v", code, body)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, "127.0.0.1:0") }()
	select {
	case <-alerts:
	case <-time.After(5 * time.Second):
		t.Fatal("no alerts after the first run")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run: %v", err)
	}
}

func TestTheCommandsOfALoggedInProfile(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	h := s.Handler()
	for _, tt := range []struct{ method, path string }{{"GET", "/api/v1/history"}, {"POST", "/api/v1/explain"}, {"POST", "/api/v1/mute"}, {"POST", "/api/v1/unmute"}} {
		if code, _ := call(t, h, tt.method, tt.path, s.Token, map[string]any{"cve": "CVE-2031-1", "args": []string{"x"}}); code != http.StatusServiceUnavailable {
			t.Errorf("%s %s without what it needs: %d", tt.method, tt.path, code)
		}
	}
	var asked string
	s.Explain = func(_ context.Context, id string, systems []string) (any, error) {
		asked = id + " " + strings.Join(systems, ",")
		return map[string]string{"cve": id}, nil
	}
	if code, _ := call(t, h, "POST", "/api/v1/explain", s.Token, map[string]any{"cve": "not a cve"}); code != http.StatusBadRequest {
		t.Errorf("explain without a CVE: %d", code)
	}
	if code, body := call(t, h, "POST", "/api/v1/explain", s.Token, map[string]any{"cve": "cve-2031-1001", "systems": []string{"web"}}); code != http.StatusOK || body["cve"] != "CVE-2031-1001" || asked != "CVE-2031-1001 web" {
		t.Errorf("explain: %d, %v, asked %q", code, body, asked)
	}
	s.Mute = func(context.Context, MuteRequest) ([]byte, error) {
		return nil, fmt.Errorf("nothing that's open matches x")
	}
	if code, body := call(t, h, "POST", "/api/v1/mute", s.Token, map[string]any{"args": []string{"x"}}); code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "nothing that's open") {
		t.Errorf("a mute that matches nothing: %d, %v", code, body)
	}
	if code, _ := call(t, h, "POST", "/api/v1/mute", "", map[string]any{"args": []string{"x"}}); code != http.StatusUnauthorized {
		t.Errorf("mute without the token: %d", code)
	}
}

func TestAnUploadedPackageList(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	h := s.Handler()
	key := joined(t, s, "shop-api")
	list, err := os.ReadFile("../collect/testdata/cyclonedx-syft.json")
	if err != nil {
		t.Fatal(err)
	}
	send := func(key string, body []byte) (int, map[string]any) {
		req := httptest.NewRequest("POST", "/collector/v1/upload", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if code, _ := send("smmk_nobody", list); code != http.StatusUnauthorized {
		t.Errorf("an upload with a key nobody has: %d", code)
	}
	if code, body := send(key, []byte(`{"bomFormat":"SPDX"}`)); code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "isn't a CycloneDX document") {
		t.Errorf("a list that isn't CycloneDX: %d, %v", code, body)
	}
	if code, body := send(key, list); code != http.StatusOK || body["packages"] == 0.0 {
		t.Fatalf("upload: %d, %v", code, body)
	}

	// read four days later: an upload holds until the next one, unlike a machine's report
	rd := Reader{Store: s.Store, Now: func() time.Time { return noon.Add(4 * 24 * time.Hour) }, Wait: time.Second, Poll: 10 * time.Millisecond}
	sys := config.System{Name: "shop-api", Collector: "shop-api"}
	found, _, err := rd.Read(t.Context(), sys)
	if err != nil || len(found) != 1 || found[0].Machine != nil || len(found[0].Packages) == 0 {
		t.Fatalf("read: %+v, %v", found, err)
	}
	began := time.Now()
	if _, err := rd.Setting(t.Context(), sys, collect.Setting{Program: "nginx", Name: "server_tokens"}); err == nil || !strings.Contains(err.Error(), "uploaded package list") || time.Since(began) > 500*time.Millisecond {
		t.Errorf("a setting from an upload should be refused at once: %v after %s", err, time.Since(began))
	}
	cs, _ := s.Store.Collectors(t.Context())
	if len(cs) != 1 || cs[0].Kind != store.KindUpload || !cs[0].Reported.Equal(noon) {
		t.Errorf("collectors: %+v", cs)
	}
}

func TestContainersFromDockerAreSystems(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	key := joined(t, s, "web")
	machine := ubuntu(t)
	// the Ubuntu machine runs dockerd, which is a gap until --docker covers its containers
	if !strings.Contains(machine, "dockerd") {
		machine = strings.Replace(machine, "@@processes\n", "@@processes\ndockerd\n", 1)
	}
	kuma := collect.Inventory{Name: "kuma", OS: "Debian GNU/Linux 12 (bookworm)", Packages: []collect.Package{{Name: "nodejs", Version: "20.18.0", Type: "binary"}}}
	body := map[string]any{"machine": machine, "version": "1.2.3", "docker": Containers{Containers: []collect.Inventory{kuma}, Gaps: []string{"container broken couldn't be read: no such image"}}}
	if code, out := call(t, s.Handler(), "POST", "/collector/v1/report", key, body); code != http.StatusOK {
		t.Fatalf("report: %d, %v", code, out)
	}
	rd := Reader{Store: s.Store, Now: func() time.Time { return clock }}
	found, gaps, err := rd.Read(t.Context(), config.System{Name: "web", Collector: "web"})
	if err != nil || len(found) != 2 {
		t.Fatalf("read: %+v, %v", found, err)
	}
	if found[1].Name != "web: kuma" || found[1].Machine != nil || found[1].Packages[0].Name != "nodejs" || found[0].Machine == nil {
		t.Errorf("found: %+v", found)
	}
	joinedGaps := strings.Join(gaps, " | ")
	if strings.Contains(joinedGaps, "which aren't covered") || !strings.Contains(joinedGaps, "web: container broken couldn't be read") {
		t.Errorf("gaps: %s", joinedGaps)
	}

	// without --docker, the gap stays and there are no containers
	if code, _ := call(t, s.Handler(), "POST", "/collector/v1/report", key, map[string]any{"machine": machine}); code != http.StatusOK {
		t.Fatal("report without docker")
	}
	found, gaps, _ = rd.Read(t.Context(), config.System{Name: "web", Collector: "web"})
	if len(found) != 1 || !strings.Contains(strings.Join(gaps, " "), "which aren't covered") {
		t.Errorf("without docker: %d found, gaps %q", len(found), gaps)
	}
}

func TestAClustersReport(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	key := joined(t, s, "homelab")
	web := collect.Inventory{Name: "shop/web, container web", Packages: []collect.Package{{Name: "nginx", Version: "1.29", Type: "container image"}}, Gaps: []string{"there's no package list for image nginx:1.29"}}
	send := func(body map[string]any) (int, string) {
		code, out := call(t, s.Handler(), "POST", "/collector/v1/report", key, body)
		return code, fmt.Sprint(out)
	}
	good := Containers{Containers: []collect.Inventory{web}, Gaps: []string{"routes couldn't be read"}}
	if code, out := send(map[string]any{"cluster": good, "version": "1.2.3"}); code != http.StatusOK {
		t.Fatalf("report: %d, %v", code, out)
	}
	// none of these replaces it
	for want, body := range map[string]map[string]any{
		"nothing in it": {"cluster": Containers{}}, "no name": {"cluster": Containers{Containers: []collect.Inventory{{}}}}, "not both": {"cluster": good, "machine": ubuntu(t)},
	} {
		if code, out := send(body); code != http.StatusBadRequest || !strings.Contains(out, want) {
			t.Errorf("%s: %d, %s", want, code, out)
		}
	}
	rd := Reader{Store: s.Store, Now: func() time.Time { return clock }}
	sys := config.System{Name: "homelab", Collector: "homelab"}
	found, gaps, err := rd.Read(t.Context(), sys)
	if err != nil || len(found) != 1 || found[0].Name != "homelab: shop/web, container web" || found[0].Machine != nil || len(found[0].Gaps) != 1 {
		t.Errorf("found %+v, %v", found, err)
	}
	if len(gaps) != 1 || gaps[0] != "homelab: routes couldn't be read" {
		t.Errorf("gaps %q", gaps)
	}
	if _, err := rd.Setting(t.Context(), sys, collect.Setting{Program: "nginx", Name: "listen"}); err == nil || !strings.Contains(err.Error(), "doesn't look inside containers") {
		t.Errorf("a setting: %v", err)
	}
	// two containers run the same image, whose packages come once and compressed
	web.Gaps, web.Image = nil, "k1"
	other := web
	other.Name, other.Image = "shop/db, container db", "k2"
	twin := web
	twin.Name = "shop/api, container api"
	b, err := json.Marshal(map[string]any{"cluster": Containers{Containers: []collect.Inventory{web, twin, other}, Images: map[string]collect.Image{"k1": {Packages: []collect.Package{{Name: "zlib"}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	pack := func(b []byte) int {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write(b)
		_ = w.Close()
		r := httptest.NewRequest("POST", "/collector/v1/report", &z)
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		return rec.Code
	}
	if code := pack(b); code != http.StatusOK {
		t.Fatalf("compressed: %d", code)
	}
	if code := pack(append([]byte(`{"version":"`), bytes.Repeat([]byte("x"), MaxUnpacked)...)); code != http.StatusBadRequest {
		t.Errorf("one that never stops: %d", code)
	}
	found, _, err = rd.Read(t.Context(), sys)
	if err != nil || len(found) != 3 {
		t.Fatalf("%d found, %v", len(found), err)
	}
	for i, want := range []string{"zlib nginx", "zlib nginx", "nginx"} {
		var names []string
		for _, p := range found[i].Packages {
			names = append(names, p.Name)
		}
		if got := strings.Join(names, " "); got != want || (len(found[i].Gaps) == 0) != (i < 2) {
			t.Errorf("%s has %s, gaps %q", found[i].Name, got, found[i].Gaps)
		}
	}
	// what the nodes' collectors read makes a machine of them, but one without settings
	nodes := collect.Inventory{Name: "nodes, Example OS, amd64", Kernel: &collect.Kernel{Version: "6.18.65"}}
	broken := collect.Inventory{Name: "nodes, Other OS, amd64", Kernel: &collect.Kernel{Version: "6"}}
	kernels := map[string]string{nodes.Name: "@@node\n@@kernel\nLinux\n6.18.65\nx86_64\n@@loaded\ntls\n@@loadable\nkernel/net/tls/tls.ko\n@@end\n", broken.Name: "half of"}
	if code, out := send(map[string]any{"cluster": Containers{Containers: []collect.Inventory{web, nodes, broken}, Kernels: kernels}}); code != http.StatusOK {
		t.Fatalf("with nodes: %d, %s", code, out)
	}
	found, _, err = rd.Read(t.Context(), sys)
	if err != nil || len(found) != 3 {
		t.Fatalf("%d found, %v", len(found), err)
	}
	if m := found[1].Machine; found[0].Machine != nil || m == nil || m.HasSettings() || len(found[1].Kernel.Modules) != 1 || !strings.Contains(m.Module("tls").Text, "is loaded") {
		t.Errorf("nodes: %+v", found[1])
	}
	if found[2].Machine != nil || found[2].Kernel.Version != "6" || !strings.Contains(strings.Join(found[2].Gaps, " "), "couldn't be used") {
		t.Errorf("nodes whose reading is broken: %+v", found[2])
	}
	clock = clock.Add(73 * time.Hour)
	if _, _, err := rd.Read(t.Context(), sys); err == nil || !strings.Contains(err.Error(), "too long ago") {
		t.Errorf("an old report: %v", err)
	}
}
