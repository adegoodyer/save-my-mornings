// Package server runs smm all the time: a run every hour and an HTTP API for what it found. It's
// one program with one database, so only one copy may run at once.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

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

	mu   sync.Mutex
	last store.Run // the latest run that finished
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

	timer := time.NewTimer(0) // the first run straight away
	defer timer.Stop()
	for {
		select {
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
			}
			timer.Reset(s.Every)
		}
	}
}

// Once does one run: it reads what the CVE list published since the last run. Matching it with
// what runs needs collectors, which aren't built yet.
func (s *Server) Once(ctx context.Context) (store.Run, error) {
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
	return headers(mux)
}

// health says that it's running and how the last run went. It's always 200 while the server
// answers: a CVE list that's down isn't a reason for Kubernetes to restart it.
func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	last := s.lastRun()
	body := map[string]any{"ok": true, "version": s.Version}
	if !last.Finished.IsZero() {
		body["last_run"] = last.Finished.UTC().Format(time.RFC3339)
		if last.Error != "" {
			body["last_run_error"] = last.Error
		}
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

func (s *Server) latest(w http.ResponseWriter, _ *http.Request) {
	last := s.lastRun()
	if last.Finished.IsZero() {
		reply(w, http.StatusServiceUnavailable, map[string]string{"error": "no run has finished yet"})
		return
	}
	reply(w, http.StatusOK, map[string]any{"started": last.Started, "finished": last.Finished, "since": last.Since, "published": last.Published, "error": last.Error})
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
