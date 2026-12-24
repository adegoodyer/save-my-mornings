package cli

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// behind stands in for whatever checks requests before the server, such as an access proxy:
// it refuses any request without its header.
func behind(next http.Handler, want string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Access") != want {
			http.Error(w, "no access", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A collector joins through an access proxy, reports this machine, answers a question and the
// server's status is shown, as somebody would type it.
func TestACollectorReportsFromTheCommandLine(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the collector reads a Linux machine")
	}
	st, err := store.Open(t.TempDir())
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	const token = "0123456789abcdef0123456789abcdef"
	s := &server.Server{Store: st, Token: token, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return noon }, Version: "1.2.3",
		Status: func(ctx context.Context, at time.Time) (any, error) { return Load(ctx, st, 25*time.Hour, at) }}
	srv := httptest.NewServer(behind(s.Handler(), "let-me-in"))
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	dir := t.TempDir()
	t.Setenv("SMM_SERVER", url)
	t.Setenv("SMM_SERVER_TOKEN", token)
	t.Setenv("SMM_COLLECTOR_FILE", filepath.Join(dir, "collector.json"))
	must(t, os.WriteFile(filepath.Join(dir, "access"), []byte("let-me-in\n"), 0o600))

	// the API's own commands go round the proxy here, by asking the server directly
	direct := httptest.NewServer(s.Handler())
	t.Cleanup(direct.Close)
	t.Setenv("SMM_SERVER", strings.Replace(direct.URL, "127.0.0.1", "localhost", 1))
	_, out, _ := typed(t, noon, "server", "invite", "web")
	invite := regexp.MustCompile(`smm(-[0-9A-Z]{4}){4}`).FindString(out)

	if code, _, errs := typed(t, noon, "collector", "join", url, invite); code != ExitError || !strings.Contains(errs, "403") {
		t.Errorf("joining without the proxy's header: exit %d, %s", code, errs)
	}
	if code, _, errs := typed(t, noon, "collector", "join", url, invite, "--header", "Authorization=env:X"); code != ExitError || !strings.Contains(errs, "can't be set") {
		t.Errorf("a header that would replace the key: exit %d, %s", code, errs)
	}
	if code, out, errs := typed(t, noon, "collector", "join", url, invite, "--header", "X-Access=file:"+filepath.Join(dir, "access")); code != ExitOK {
		t.Fatalf("join: exit %d, %s%s", code, out, errs)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "collector.json"))
	must(t, err)
	if strings.Contains(string(saved), "let-me-in") || !strings.Contains(string(saved), `"file": "`+filepath.Join(dir, "access")) {
		t.Errorf("the header's secret was copied or where it's kept wasn't:\n%s", saved)
	}

	_, err = st.Ask(t.Context(), "web", "nginx server_tokens", noon)
	must(t, err)
	if code, _, errs := typed(t, noon, "collector", "run", "--once"); code != ExitOK || !strings.Contains(errs, "reported this machine") || !strings.Contains(errs, "answered about nginx server_tokens") {
		t.Fatalf("run --once: exit %d, %s", code, errs)
	}
	r, err := st.LatestReport(t.Context(), "web")
	if err != nil || !strings.Contains(r.Machine, "@@end") || r.Version == "" {
		t.Errorf("the report: %v, version %q", err, r.Version)
	}
	waiting, _ := st.Waiting(t.Context(), "web", time.Time{})
	if len(waiting) != 0 {
		t.Errorf("the question wasn't answered: %+v", waiting)
	}

	id, err := st.Start(t.Context(), noon, noon.Add(-time.Hour))
	must(t, err)
	must(t, st.Finish(store.Run{ID: id, Started: noon, Since: noon.Add(-time.Hour), Finished: noon}))
	if code, out, errs := typed(t, noon, "server", "status"); code != ExitOK || !strings.Contains(out, "The server's last check asked Claude 0 questions. It asked 0 questions in the last 24 hours.") {
		t.Errorf("server status: exit %d, %s%s", code, out, errs)
	}
	if code, _, errs := typed(t, noon, "server", "test-alert"); code != ExitError || !strings.Contains(errs, "no Slack webhook") {
		t.Errorf("test-alert without Slack: exit %d, %s", code, errs)
	}
	if code, out, _ := typed(t, noon, "server", "status", "--json"); code != ExitOK || !json.Valid([]byte(out)) {
		t.Errorf("server status --json: exit %d, %s", code, out)
	}
}

// fakeServer answers a collector the way the server does and keeps what it was sent.
type fakeServer struct {
	mu        sync.Mutex
	reports   int
	report    []byte // the last one
	answered  []string
	questions []store.Question
	gone      bool
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"this collector was removed from the server"}`))
		return
	}
	switch {
	case r.URL.Path == "/collector/v1/report":
		f.reports++
		body := io.Reader(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			body, _ = gzip.NewReader(r.Body)
		}
		f.report, _ = io.ReadAll(body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	case r.URL.Path == "/collector/v1/questions":
		qs := f.questions
		f.questions = nil
		_ = json.NewEncoder(w).Encode(map[string]any{"questions": append([]store.Question{}, qs...)})
	case strings.HasPrefix(r.URL.Path, "/collector/v1/answers/"):
		var in struct {
			Fact  *struct{ Kind, Text string }
			Error string
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.answered = append(f.answered, strings.TrimPrefix(r.URL.Path, "/collector/v1/answers/")+":"+in.Error)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

func TestRunStopsWhenTheCollectorIsRemoved(t *testing.T) {
	f := &fakeServer{questions: []store.Question{{ID: 4, Setting: "notepad colour"}}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var said []string
	var mu sync.Mutex
	c := &collecting{
		remote: remote{server: srv.URL, token: "k", client: srv.Client()}, version: "1.2.3", wait: "0s",
		say:      func(format string, a ...any) { mu.Lock(); said = append(said, format); mu.Unlock() },
		snapshot: func(context.Context) (string, error) { return "@@end\n", nil },
		every:    time.Hour, look: 20 * time.Millisecond, retry: 10 * time.Millisecond,
	}
	done := make(chan error, 1)
	go func() { done <- c.run(t.Context()) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		ready := f.reports >= 1 && len(f.answered) == 1
		f.mu.Unlock()
		if ready || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.mu.Lock()
	if len(f.answered) != 1 || !strings.Contains(f.answered[0], "4:smm can't read the settings of") {
		t.Errorf("a setting outside the fixed list wasn't refused: %v", f.answered)
	}
	f.gone = true
	f.mu.Unlock()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "removed") {
			t.Errorf("run ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run kept going after the collector was removed")
	}
}

// snapd rewrites its state.json whenever the collector asks it for the snaps, so that file mustn't
// count as a change. A snap installed or removed does.
func TestTheFingerprintFollowsPackagesNotSnapdsState(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		full := filepath.Join(root, path)
		must(t, os.MkdirAll(filepath.Dir(full), 0o755))
		must(t, os.WriteFile(full, []byte(content), 0o644))
	}
	write("var/lib/dpkg/status", "Package: curl\n")
	write("var/lib/snapd/state.json", `{"last":1}`)
	write("var/lib/snapd/snaps/core22_1722.snap", "")
	write("proc/sys/kernel/osrelease", "6.8.0-155-generic\n")
	before := fingerprintUnder(root)

	write("var/lib/snapd/state.json", `{"last":2, "bigger": true}`)
	if fingerprintUnder(root) != before {
		t.Error("snapd's state.json changing counted as a change")
	}
	write("var/lib/snapd/snaps/lxd_31333.snap", "")
	if fingerprintUnder(root) == before {
		t.Error("a snap installed didn't count")
	}
	after := fingerprintUnder(root)
	write("var/lib/dpkg/status", "Package: curl\nPackage: vim\n")
	if fingerprintUnder(root) == after {
		t.Error("a deb installed didn't count")
	}
	after = fingerprintUnder(root)
	write("proc/sys/kernel/osrelease", "6.8.0-156-generic\n")
	if fingerprintUnder(root) == after {
		t.Error("a new kernel didn't count")
	}
}

// With --docker the report carries the containers, read through Docker's socket.
func TestAReportWithDocker(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sock)
	must(t, err)
	docker := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"aaa","Names":["/kuma"],"Image":"louislam/uptime-kuma:2.0.2","ImageID":"sha256:img1","Ports":[]}]`))
	})}
	go func() { _ = docker.Serve(l) }()
	t.Cleanup(func() { _ = docker.Close() })
	abs, _ := filepath.Abs("../collect/testdata/nginx.json")
	syft := filepath.Join(t.TempDir(), "syft")
	must(t, os.WriteFile(syft, []byte("#!/bin/sh\ncat '"+abs+"'\n"), 0o700))

	f := &fakeServer{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := &collecting{
		remote: remote{server: srv.URL, token: "k", client: srv.Client()}, version: "1.2.3", wait: "0s",
		say:      func(string, ...any) {},
		snapshot: func(context.Context) (string, error) { return "@@end\n", nil },
		docker:   &collect.Docker{Socket: sock, Syft: collect.Syft{Command: syft}},
	}
	must(t, c.once(t.Context()))
	var got struct {
		Docker struct {
			Containers []struct{ Name string }
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := json.Unmarshal(f.report, &got); err != nil || len(got.Docker.Containers) != 1 || got.Docker.Containers[0].Name != "kuma" {
		t.Errorf("the report: %s, %v", f.report, err)
	}
}

// N.4: whatever a server asks for, a collector only reads settings from its own list.
func TestACollectorRefusesWhatIsntOnItsList(t *testing.T) {
	asks := []string{"/etc/shadow", "cat /etc/shadow", "file /etc/shadow", "nginx /etc/shadow", "nginx ../../shadow", "nginx listen /etc/shadow",
		"nginx listen'; cat /etc/shadow; '", "nginx $(cat /etc/shadow)", "nginx listen\ncat /etc/shadow", "nginx .*", "redis requirepass", "sshd HostKey", ""}
	f := &fakeServer{}
	for i, a := range asks {
		f.questions = append(f.questions, store.Question{ID: int64(i + 1), Setting: a})
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := &collecting{remote: remote{server: srv.URL, token: "k", client: srv.Client()}, say: func(string, ...any) {}}
	if err := c.answer(t.Context(), "0s"); err != nil {
		t.Fatal(err)
	}
	if len(f.answered) != len(asks) {
		t.Fatalf("%d answers to %d questions: %q", len(f.answered), len(asks), f.answered)
	}
	for i, got := range f.answered {
		// an answer with an error has no fact in it, so nothing was read
		if _, refusal, _ := strings.Cut(got, ":"); refusal == "" {
			t.Errorf("%q was answered rather than refused", asks[i])
		}
	}
}

// With --cluster it reports when something in the cluster changes and answers no questions.
func TestAClusterIsReportedWhenItChanges(t *testing.T) {
	f := &fakeServer{questions: []store.Question{{ID: 1, Setting: "nginx listen"}}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var mu sync.Mutex
	now, failing, reads := collect.Cluster{Systems: []collect.Inventory{{Name: "shop/web, container web"}}}, false, 0
	c := &collecting{
		remote: remote{server: srv.URL, token: "k", client: srv.Client()}, say: func(string, ...any) {}, wait: "0s", look: 5 * time.Millisecond, retry: time.Millisecond,
		cluster: func(context.Context) (collect.Cluster, error) {
			mu.Lock()
			defer mu.Unlock()
			reads++
			if failing {
				return collect.Cluster{}, errors.New("no answer")
			}
			out := now
			out.Systems = append([]collect.Inventory{}, now.Systems...)
			out.Systems[0].Collected = time.Now()
			return out, nil
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.run(ctx) }()
	reports := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.reports }
	more := func(n int) { // waits until it has looked n more times
		mu.Lock()
		to := reads + n
		mu.Unlock()
		for range 2000 {
			mu.Lock()
			there := reads >= to
			mu.Unlock()
			if there {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("it stopped looking")
	}
	more(5)
	if n := reports(); n != 1 {
		t.Errorf("%d reports of a cluster that didn't change", n)
	}
	mu.Lock()
	failing = true
	mu.Unlock()
	more(3)
	if n := reports(); n != 1 {
		t.Errorf("%d reports, though the cluster couldn't be read", n)
	}
	mu.Lock()
	failing = false
	now.Systems = append(now.Systems, collect.Inventory{Name: "shop/db, container db"})
	mu.Unlock()
	more(4)
	cancel()
	must(t, <-done)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reports != 2 || !strings.Contains(string(f.report), "shop/db") || strings.Contains(string(f.report), `"machine"`) {
		t.Errorf("%d reports, the last: %s", f.reports, f.report)
	}
	if len(f.answered) != 1 || !strings.Contains(f.answered[0], "doesn't look inside containers") {
		t.Errorf("answers: %q", f.answered)
	}
}

// What's known is reported while images are still being scanned, then the rest once they have been. An
// image that several containers run is only sent once.
func TestImagesAreScannedWhileItReports(t *testing.T) {
	f := &fakeServer{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	const pod = `{"kind":"PodList","items":[{"metadata":{"namespace":"shop","name":"a"},"spec":{"containers":[{"name":"web","image":"nginx:1.29"}]},"status":{"phase":"Running"}},
		{"metadata":{"namespace":"shop","name":"b"},"spec":{"containers":[{"name":"web","image":"nginx:1.29"}]},"status":{"phase":"Running"}}]}`
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/pods" {
			_, _ = w.Write([]byte(pod))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(kube.Close)
	let := make(chan struct{})
	images := &collect.Images{Dir: t.TempDir(), Scan: func(context.Context, string, string) (collect.Image, error) {
		<-let
		return collect.Image{OS: "Alpine", Packages: []collect.Package{{Name: "zlib", Version: "1.3"}}}, nil
	}}
	api := collect.API{URL: kube.URL, Client: kube.Client(), Images: images}
	c := &collecting{remote: remote{server: srv.URL, token: "k", client: srv.Client()}, say: func(string, ...any) {}, wait: "0s", look: time.Hour, retry: time.Millisecond, cluster: api.Read, images: images}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.run(ctx) }()
	report := func(n int) string {
		t.Helper()
		for range 3000 {
			f.mu.Lock()
			got, there := string(f.report), f.reports >= n
			f.mu.Unlock()
			if there {
				return got
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("no report %d", n)
		return ""
	}
	if got := report(1); !strings.Contains(got, "waiting to be scanned") || strings.Contains(got, "zlib") {
		t.Errorf("before the scan: %s", got)
	}
	close(let)
	got := report(2)
	var in struct{ Cluster server.Containers }
	if err := json.Unmarshal([]byte(got), &in); err != nil || len(in.Cluster.Containers) != 2 || len(in.Cluster.Images) != 1 || strings.Count(got, "zlib") != 1 || strings.Contains(got, "no package list") {
		t.Errorf("after the scan: %v\n%s", err, got)
	}
	cancel()
	must(t, <-done)

	// with --once there's no second report, so it scans first
	f = &fakeServer{}
	second := httptest.NewServer(f)
	t.Cleanup(second.Close)
	api.Images = &collect.Images{Dir: t.TempDir(), Scan: images.Scan}
	c = &collecting{remote: remote{server: second.URL, token: "k", client: second.Client()}, say: func(string, ...any) {}, cluster: api.Read, images: api.Images}
	must(t, c.once(t.Context()))
	if f.reports != 1 || !strings.Contains(string(f.report), "zlib") {
		t.Errorf("%d reports, the last: %s", f.reports, f.report)
	}
}

func TestClusterOptions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "collector.json")
	must(t, os.WriteFile(file, []byte(`{"server":"https://smm.example.com","name":"lab","key":"k"}`), 0o600))
	t.Setenv("SMM_COLLECTOR_FILE", file)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	for want, args := range map[string][]string{
		"one collector for each": {"--docker", "--cluster"}, "--nodes only goes with": {"--nodes", "smm-node"}, "doesn't go with --once": {"--cluster", "--once", "--nodes", "smm-node"}, "--dns only goes with": {"--dns", "192.0.2.53"}, "--scanner only goes with": {"--scanner", "http://127.0.0.1:1"}, "isn't a scanner's address": {"--cluster", "--scanner", "127.0.0.1:1"}, "isn't a pod": {"--cluster"},
	} {
		if code, _, errs := typed(t, noon, append([]string{"collector", "run", "--once"}, args...)...); code != ExitError || !strings.Contains(errs, want) {
			t.Errorf("%q: exit %d, %s", args, code, errs)
		}
	}
}
