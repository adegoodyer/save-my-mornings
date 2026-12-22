package server

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/cve"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
)

// Worker is the investigator or the assessor: a pod of its own that only the server talks to.
// The investigator reads the web and is never told about a system. The assessor sees one system
// and can't reach anything but Claude.
type Worker struct {
	Investigator *investigate.Builder // only for the investigator
	Assessor     assess.Model         // only for the assessor
	// Model answers the server's own questions while it checks systems: the assessor's has no
	// tools and the investigator's can search the web. The server only sends the investigator
	// questions about public records, never what a system runs.
	Model   assess.Model
	Token   string // the server's internal token
	Log     *slog.Logger
	Version string
}

// Result is the assessor's answer, with what its JSON leaves out.
type Result struct {
	Assessment assess.Assessment `json:"assessment"`
	Overruled  string            `json:"overruled,omitempty"`
	Claimed    assess.Verdict    `json:"claimed,omitempty"`
	Unlikely   bool              `json:"unlikely,omitempty"`
}

// Serve answers until ctx ends.
func (w *Worker) Serve(ctx context.Context, listen string) error {
	if len(w.Token) < 32 {
		return errors.New("the investigator and the assessor need the server's internal token, of at least 32 characters")
	}
	srv := &http.Server{Addr: listen, Handler: w.Handler(), ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	served := make(chan error, 1)
	go func() { served <- srv.ListenAndServe() }()
	role := "assessor"
	if w.Investigator != nil {
		role = "investigator"
	}
	w.Log.Info("serving", "role", role, "address", listen, "version", w.Version)
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}

// Handler serves its one job and the health check.
func (w *Worker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) {
		reply(rw, http.StatusOK, map[string]any{"ok": true, "version": w.Version})
	})
	if w.Investigator != nil {
		mux.HandleFunc("POST /internal/v1/casefile", w.internal(w.caseFile))
	}
	if w.Assessor != nil {
		mux.HandleFunc("POST /internal/v1/assess", w.internal(w.assess))
	}
	if w.Model != nil {
		mux.HandleFunc("POST /internal/v1/ask", w.internal(w.ask))
	}
	return headers(mux)
}

func (w *Worker) internal(next http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(w.Token)) != 1 {
			reply(rw, http.StatusUnauthorized, map[string]string{"error": "only the server may ask"})
			return
		}
		next(rw, r)
	}
}

// caseFile builds one from public sources and the web. It's only ever given a CVE number.
func (w *Worker) caseFile(rw http.ResponseWriter, r *http.Request) {
	var in struct{ CVE string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in); err != nil || !isID(in.CVE) {
		reply(rw, http.StatusBadRequest, map[string]string{"error": "send a CVE number or a GitHub advisory"})
		return
	}
	c, err := w.Investigator.Build(r.Context(), in.CVE)
	if err != nil {
		reply(rw, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if err := w.Investigator.Research(r.Context(), &c); err != nil {
		w.Log.Warn("the web search failed, so the case file has a gap", "cve", in.CVE, "error", err.Error())
	}
	reply(rw, http.StatusOK, c)
}

func (w *Worker) assess(rw http.ResponseWriter, r *http.Request) {
	var req assess.Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil || !isID(req.CVE) {
		reply(rw, http.StatusBadRequest, map[string]string{"error": "send a request with a CVE number"})
		return
	}
	a, err := assess.Assess(r.Context(), w.Assessor, req)
	if err != nil {
		reply(rw, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	reply(rw, http.StatusOK, Result{Assessment: a, Overruled: a.Overruled, Claimed: a.Claimed, Unlikely: a.Unlikely})
}

// asked is one question for Claude: what to do, the shape of the answer and the input.
type asked struct {
	System string `json:"system"`
	Schema string `json:"schema"`
	Input  string `json:"input"`
}

func (w *Worker) ask(rw http.ResponseWriter, r *http.Request) {
	var in asked
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&in); err != nil || in.System == "" || in.Schema == "" {
		reply(rw, http.StatusBadRequest, map[string]string{"error": "send what to do, the shape of the answer and the input"})
		return
	}
	raw, err := w.Model.Ask(r.Context(), in.System, in.Schema, in.Input)
	if err != nil {
		reply(rw, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(raw)
}

func isID(id string) bool { return cve.IsNumber(id) || cve.IsAdvisory(id) }

// Remote is the server's side of a worker.
type Remote struct {
	URL    string // such as http://smm-investigator:8080
	Token  string
	Client *http.Client
}

// CaseFile asks the investigator for one.
func (r Remote) CaseFile(ctx context.Context, id string) (investigate.CaseFile, error) {
	var c investigate.CaseFile
	return c, r.post(ctx, "/internal/v1/casefile", map[string]string{"cve": id}, &c)
}

// Assess asks the assessor for a verdict.
func (r Remote) Assess(ctx context.Context, req assess.Request) (assess.Assessment, error) {
	var res Result
	if err := r.post(ctx, "/internal/v1/assess", req, &res); err != nil {
		return assess.Assessment{}, err
	}
	a := res.Assessment
	a.Overruled, a.Claimed, a.Unlikely = res.Overruled, res.Claimed, res.Unlikely
	return a, nil
}

// Health gives the version that the worker answers its health check with.
func (r Remote) Health(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(r.URL, "/")+"/healthz", nil)
	if err != nil {
		return "", err
	}
	resp, err := r.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct{ Version string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out); err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return out.Version, fmt.Errorf("%s answered %s", r.URL, resp.Status)
	}
	return out.Version, nil
}

// Ask sends one question to the worker's Claude, so that a Remote can stand in for a model.
func (r Remote) Ask(ctx context.Context, system, schema, input string) (json.RawMessage, error) {
	var out json.RawMessage
	return out, r.post(ctx, "/internal/v1/ask", asked{System: system, Schema: schema, Input: input}, &out)
}

func (r Remote) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(r.URL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+r.Token)
	resp, err := r.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("%s answered %s: %s", r.URL, resp.Status, e.Error)
	}
	return json.Unmarshal(raw, out)
}
