// Package server runs smm all the time: a run every hour and an HTTP API for what it found. It's
// one program with one database, so only one copy may run at once.
package server

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// News is the public list of CVEs.
type News interface {
	Changes(ctx context.Context, since, now time.Time, use func(cve.Record)) error
}

// Server is the parts that the server needs. Tests replace them.
type Server struct {
	Store    *store.Store
	News     News
	Every    time.Duration // between runs
	CatchUp  time.Duration // how far back the first run looks
	KeepRuns time.Duration
	// Status gives what's open, as smm status shows it.
	Status func(ctx context.Context, at time.Time) (any, error)
	// Token is what a request to the API has to send. Empty turns the API off, as what it
	// shows is a list of weak spots.
	Token   string
	Log     *slog.Logger
	Now     func() time.Time
	Version string
	// Investigator and Assessor are the pods that use Claude. Without them, the endpoints that need
	// them say so and there's no self-test.
	Investigator, Assessor *Remote
	TestEvery              time.Duration // between self-tests
	// TestRetry is how soon a self-test that failed is tried again, such as when the assessor
	// was still starting. 5 minutes when it's 0.
	TestRetry time.Duration
	// WorkersFor is how long the first run and self-test wait for the investigator and the
	// assessor to run the server's own version. A new version replaces the server at once, but
	// the old workers keep answering until the new ones have installed Claude Code. They may
	// not know what the new server asks. 10 minutes when it's 0.
	WorkersFor time.Duration
	// Proxies are the ones in front of the server whose X-Forwarded-For header it believes, for
	// telling one client from another. Without any, every request counts as coming from the
	// address that connected.
	Proxies []netip.Prefix
	// Alert sends what needs a person, after each run and every few minutes so that the morning
	// message goes when quiet hours end. TestAlert sends a test message. Both are nil without Slack.
	Alert, TestAlert func(ctx context.Context) error
	// What smm history, explain, mute and unmute do on a profile that's logged in to this server.
	// Each is nil until the server has what it needs. The API then says so.
	History func(ctx context.Context, cve string, evidence, asJSON bool) ([]byte, error)
	Explain func(ctx context.Context, cve string, systems []string) (any, error)
	Mute    func(ctx context.Context, m MuteRequest) ([]byte, error)
	Unmute  func(ctx context.Context, args []string) ([]byte, error)
	// SilentAfter is how long a collector can be quiet before it's a problem: a day when 0.
	// Heartbeat is an address to contact after each run that finished, for an outside monitor.
	SilentAfter time.Duration
	Heartbeat   string
	// BadHeartbeat means heartbeat.url was set to something that isn't an https address, so no
	// heartbeat is sent and it's raised as a problem instead of stopping the server.
	BadHeartbeat bool
	// Check checks the systems that collectors report on, as smm check does. Without it, a run
	// only reads what the CVE list published.
	Check func(ctx context.Context, systems []config.System) (store.Run, error)
	// Answers gives the sites that were asked for something since the last call. The error is nil
	// if a site answered at least once. Without it, a source that can't be read is never a problem.
	Answers func() map[string]error

	poll        time.Duration // how often a held request for questions looks again: a second when 0
	alertsEvery time.Duration // 5 minutes when 0
	testFails   int           // self-tests that failed in a row
	mu          sync.Mutex
	last        store.Run // the latest run that finished
	test        SelfTest
	joins       limiter
}

// Run serves the API on listen and runs every s.Every until ctx ends.
func (s *Server) Run(ctx context.Context, listen string) error {
	if s.Every < time.Minute {
		return fmt.Errorf("the time between runs is %s, which is less than a minute", s.Every)
	}
	runs, err := s.Store.Runs(ctx, 1)
	if err != nil {
		return err
	}
	if len(runs) > 0 {
		s.setLast(runs[0])
	}
	srv := &http.Server{Addr: listen, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	served := make(chan error, 1)
	go func() { served <- srv.ListenAndServe() }()
	s.Log.Info("serving", "address", listen, "version", s.Version, "every", s.Every.String(), "api", s.Token != "")
	s.waitForWorkers(ctx)

	timer := time.NewTimer(0) // the first run straight away
	defer timer.Stop()
	// the self-test: straight away and then daily, sooner after a failure. Never without an assessor
	var tests *time.Timer
	var testing <-chan time.Time
	if s.Assessor != nil {
		tests = time.NewTimer(0)
		defer tests.Stop()
		testing = tests.C
	}
	tested := make(chan bool, 1)
	var alerting <-chan time.Time
	if s.Alert != nil {
		t := time.NewTicker(cmpOr(s.alertsEvery, 5*time.Minute))
		defer t.Stop()
		alerting = t.C
	}
	for {
		select {
		case <-alerting:
			s.logAlerts(ctx)
		case <-testing:
			go func() { tested <- s.logTest(ctx) }()
		case ok := <-tested:
			next := max(s.TestEvery, time.Hour)
			if !ok {
				next = cmp.Or(s.TestRetry, 5*time.Minute)
			}
			tests.Reset(next)
		case err := <-served:
			return fmt.Errorf("the API stopped: %w", err)
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s.Log.Info("stopping")
			return srv.Shutdown(shutdown)
		case <-timer.C:
			r, err := s.Once(ctx)
			switch {
			case ctx.Err() != nil:
			case err != nil:
				s.Log.Error("the run failed", "error", err.Error())
			default:
				s.Log.Info("run finished", "published", r.Published, "since", r.Since.Format(time.RFC3339))
				if r.Error == "" {
					s.beat(ctx)
				}
			}
			if s.Alert != nil {
				s.logAlerts(ctx)
			}
			timer.Reset(s.Every)
		}
	}
}

// Once does one run: it checks the systems that collectors report on. Without an investigator and
// an assessor it only reads what the CVE list published since the last run.
func (s *Server) Once(ctx context.Context) (run store.Run, err error) {
	defer func() {
		if err := s.noteSources(ctx, err != nil); err != nil {
			s.Log.Error("couldn't note which sources answered", "error", err.Error())
		}
	}()
	if s.Check != nil {
		return s.checkCollectors(ctx)
	}
	now := s.Now()
	since := now.Add(-s.CatchUp)
	if last := s.lastRun(); !last.Finished.IsZero() && last.Error == "" && last.Finished.After(since) {
		since = last.Finished
	}
	id, err := s.Store.Start(ctx, now, since)
	if err != nil {
		return store.Run{}, err
	}
	r := store.Run{ID: id, Started: now, Since: since}
	err = s.News.Changes(ctx, since, now, func(rec cve.Record) {
		if p := rec.Published(); rec.CVEMetadata.State == "PUBLISHED" && !p.Before(since) && !p.After(now) {
			r.Published++
		}
	})
	if err != nil {
		r.Error = err.Error()
	}
	r.Finished = s.Now()
	if ferr := s.Store.Finish(r); ferr != nil {
		return r, errors.Join(err, ferr)
	}
	s.setLast(r)
	if terr := s.Store.Tidy(ctx, now.Add(-s.KeepRuns)); terr != nil {
		return r, errors.Join(err, terr)
	}
	return r, err
}

// logTest runs a self-test and says how it went.
func (s *Server) logTest(ctx context.Context) bool {
	t := s.Test(ctx)
	if ctx.Err() != nil {
		return false
	}
	if t.OK {
		s.Log.Info("self-test passed", "verdict", string(t.Verdict), "seconds", t.Seconds)
	} else {
		s.Log.Error("self-test failed: Claude or its login doesn't work. It's tried again soon", "error", t.Error)
	}
	return t.OK
}

func (s *Server) setLast(r store.Run) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = r
}

func (s *Server) lastRun() store.Run {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Handler serves the health check and the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /api/v1/status", s.api(s.status))
	mux.HandleFunc("GET /api/v1/runs/latest", s.api(s.latest))
	mux.HandleFunc("GET /api/v1/casefile/{id}", s.api(s.caseFile))
	mux.HandleFunc("GET /api/v1/selftest", s.api(s.selfTest))
	mux.HandleFunc("POST /api/v1/invites", s.api(s.invite))
	mux.HandleFunc("POST /api/v1/alerts/test", s.api(s.testAlert))
	mux.HandleFunc("GET /api/v1/history", s.api(s.history))
	mux.HandleFunc("GET /api/v1/problems", s.api(s.problems))
	mux.HandleFunc("POST /api/v1/explain", s.api(s.explain))
	mux.HandleFunc("POST /api/v1/settings", s.api(s.tell))
	mux.HandleFunc("POST /api/v1/mute", s.api(s.mute))
	mux.HandleFunc("POST /api/v1/unmute", s.api(s.unmute))
	mux.HandleFunc("GET /api/v1/collectors", s.api(s.collectors))
	mux.HandleFunc("DELETE /api/v1/collectors/{name}", s.api(s.remove))
	// collectors: join with a code, then everything else with their key
	mux.HandleFunc("POST /collector/v1/join", s.join)
	mux.HandleFunc("GET /collector/v1/check", s.collector(s.check))
	mux.HandleFunc("POST /collector/v1/report", s.collector(s.report))
	mux.HandleFunc("POST /collector/v1/upload", s.collector(s.upload))
	mux.HandleFunc("GET /collector/v1/questions", s.collector(s.questions))
	mux.HandleFunc("POST /collector/v1/answers/{id}", s.collector(s.answer))
	return headers(mux)
}

// health says that it's running and how the last run went. It's always 200 while the server
// answers: a CVE list that's down isn't a reason for Kubernetes to restart it.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	last := s.lastRun()
	body := map[string]any{"ok": true, "version": s.Version}
	if t := s.lastTest(); !t.At.IsZero() {
		body["self_test"] = t
	}
	if !last.Finished.IsZero() {
		body["last_run"] = last.Finished.UTC().Format(time.RFC3339)
		if last.Error != "" {
			body["last_run_error"] = last.Error
		}
	}
	if ps, err := s.Problems(r.Context()); err == nil && len(ps) > 0 {
		var titles []string
		for _, p := range ps {
			titles = append(titles, p.Title)
		}
		body["problems"] = titles
	}
	reply(w, http.StatusOK, body)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	out, err := s.Status(r.Context(), s.Now())
	if err != nil {
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) latest(w http.ResponseWriter, r *http.Request) {
	runs, err := s.Store.Runs(r.Context(), 1)
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if len(runs) == 0 {
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": "no run has finished yet"})
		return
	}
	last := runs[0]
	day, err := s.Store.Used(r.Context(), s.Now())
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, map[string]any{"started": last.Started, "finished": last.Finished, "since": last.Since, "published": last.Published, "error": last.Error,
		"questions_to_claude": last.Calls, "questions_in_a_day": day})
}

// caseFile asks the investigator about one CVE. It's only told the number.
func (s *Server) caseFile(w http.ResponseWriter, r *http.Request) {
	id := cve.Tidy(r.PathValue("id"))
	switch {
	case s.Investigator == nil:
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": "there's no investigator: the chart starts one when it has a Claude login"})
	case !isID(id):
		reply(w, http.StatusBadRequest, map[string]string{"error": "that isn't a CVE number or a GitHub advisory"})
	default:
		c, err := s.Investigator.CaseFile(r.Context(), id)
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		reply(w, http.StatusOK, c)
	}
}

// selfTest runs it now.
func (s *Server) selfTest(w http.ResponseWriter, r *http.Request) {
	if s.Assessor == nil {
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": "there's no assessor: the chart starts one when it has a Claude login"})
		return
	}
	t := s.Test(r.Context())
	code := http.StatusOK
	if !t.OK {
		code = http.StatusBadGateway
	}
	reply(w, code, t)
}

// api lets a request through only with the token.
func (s *Server) api(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Token == "" {
			reply(w, http.StatusForbidden, map[string]string{"error": "the API is off, as no token was given to the server"})
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="smm"`)
			reply(w, http.StatusUnauthorized, map[string]string{"error": "send the server's token as Authorization: Bearer <token>"})
			return
		}
		next(w, r)
	}
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// checkCollectors checks every machine whose collector has reported. A removed collector's
// machine isn't among them, so the check closes what was open on it as gone.
func (s *Server) checkCollectors(ctx context.Context) (store.Run, error) {
	reports, err := s.Store.Reports(ctx)
	if err != nil {
		return store.Run{}, err
	}
	systems := make([]config.System, 0, len(reports))
	for _, r := range reports {
		systems = append(systems, config.System{Name: r.Collector, Collector: r.Collector})
	}
	r, err := s.Check(ctx, systems)
	if !r.Finished.IsZero() {
		s.setLast(r)
	}
	return r, err
}

// waitForWorkers waits until every worker answers with the server's own version or until
// WorkersFor has passed. It carries on either way: a check that can't ask Claude leaves its CVEs to the
// next run rather than getting anything wrong.
func (s *Server) waitForWorkers(ctx context.Context) {
	var workers []*Remote
	for _, w := range []*Remote{s.Investigator, s.Assessor} {
		if w != nil {
			workers = append(workers, w)
		}
	}
	if len(workers) == 0 {
		return
	}
	deadline := time.Now().Add(cmpOr(s.WorkersFor, 10*time.Minute))
	said := false
	for {
		var behind []string
		for _, w := range workers {
			if v, err := w.Health(ctx); err != nil || v != s.Version {
				behind = append(behind, w.URL+" ("+cmpString(v, "not answering")+")")
			}
		}
		switch {
		case len(behind) == 0:
			if said {
				s.Log.Info("the investigator and the assessor are ready")
			}
			return
		case time.Now().After(deadline):
			s.Log.Warn("going ahead without the investigator and the assessor on this version", "behind", strings.Join(behind, ", "))
			return
		case !said:
			s.Log.Info("waiting for the investigator and the assessor to run this version", "version", s.Version, "behind", strings.Join(behind, ", "))
			said = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(cmpOr(s.poll*5, 5*time.Second)):
		}
	}
}

func cmpString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (s *Server) logAlerts(ctx context.Context) {
	if err := s.Alert(ctx); err != nil && ctx.Err() == nil {
		s.Log.Error("alerts couldn't be sent. They're tried again in a few minutes", "error", err.Error())
	}
}

func (s *Server) testAlert(w http.ResponseWriter, r *http.Request) {
	if s.TestAlert == nil {
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": "the server has no Slack webhook. The chart's slack.webhookSecret gives it one"})
		return
	}
	if err := s.TestAlert(r.Context()); err != nil {
		reply(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// MuteRequest is smm mute's arguments: what to mute and for how long.
type MuteRequest struct {
	Args   []string `json:"args"`
	Until  string   `json:"until,omitempty"`
	For    string   `json:"for,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// output is what a command printed, for smm on your own machine to show.
func output(w http.ResponseWriter, b []byte, err error) {
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, map[string]string{"output": string(b)})
}

func unavailable(w http.ResponseWriter, what string) {
	reply(w, http.StatusServiceUnavailable, map[string]string{"error": "the server can't " + what + " yet"})
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	if s.History == nil {
		unavailable(w, "show its history")
		return
	}
	q := r.URL.Query()
	b, err := s.History(r.Context(), q.Get("cve"), q.Get("evidence") == "1", q.Get("json") == "1")
	output(w, b, err)
}

func (s *Server) explain(w http.ResponseWriter, r *http.Request) {
	if s.Explain == nil {
		unavailable(w, "explain a CVE without its investigator and assessor. The chart's claude.loginSecret starts them")
		return
	}
	var in struct {
		CVE     string   `json:"cve"`
		Systems []string `json:"systems"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil || !isID(cve.Tidy(in.CVE)) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send a CVE number or a GitHub advisory"})
		return
	}
	report, err := s.Explain(r.Context(), cve.Tidy(in.CVE), in.Systems)
	if err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, report)
}

func (s *Server) mute(w http.ResponseWriter, r *http.Request) {
	if s.Mute == nil {
		unavailable(w, "mute")
		return
	}
	var in MuteRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil || len(in.Args) == 0 {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send what to mute"})
		return
	}
	b, err := s.Mute(r.Context(), in)
	output(w, b, err)
}

func (s *Server) unmute(w http.ResponseWriter, r *http.Request) {
	if s.Unmute == nil {
		unavailable(w, "unmute")
		return
	}
	var in struct {
		Args []string `json:"args"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil || len(in.Args) == 0 {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send what to unmute"})
		return
	}
	b, err := s.Unmute(r.Context(), in.Args)
	output(w, b, err)
}
