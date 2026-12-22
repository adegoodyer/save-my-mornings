package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

const internalToken = "abcdef0123456789abcdef0123456789"

// model answers like Claude, from what a test tells it, and keeps what it was sent.
type model struct {
	answer func(input string) (string, error)
	sent   []string
}

func (m *model) Ask(_ context.Context, _, _, input string) (json.RawMessage, error) {
	m.sent = append(m.sent, input)
	a, err := m.answer(input)
	return json.RawMessage(a), err
}

// affected quotes the package from the evidence, which the assessor's checks want.
func affected(input string) (string, error) {
	var in struct {
		Evidence []struct{ ID, From, Text string }
	}
	_ = json.Unmarshal([]byte(input), &in)
	var quote map[string]string
	for _, e := range in.Evidence {
		if e.From == "package" {
			quote = map[string]string{"evidence": e.ID, "text": strings.Fields(e.Text)[0]}
		}
	}
	answers := []map[string]any{{"question": "present", "answer": "yes", "quotes": []any{quote}}}
	for _, q := range []string{"used", "attacker_input", "exposed"} {
		answers = append(answers, map[string]any{"question": q, "answer": "not_sure", "quotes": []any{}})
	}
	b, err := json.Marshal(map[string]any{"verdict": "affected", "reason": "one build short", "attacker_gains": "control", "answers": answers, "next_check": "none", "check_name": "", "fix": "7.3.33-35"})
	return string(b), err
}

func assessor(t *testing.T, m *model) *Remote {
	t.Helper()
	w := &Worker{Assessor: m, Token: internalToken, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "1.2.3"}
	srv := httptest.NewServer(w.Handler())
	t.Cleanup(srv.Close)
	return &Remote{URL: srv.URL, Token: internalToken, Client: srv.Client()}
}

func TestTheAssessorAnswersTheServer(t *testing.T) {
	m := &model{answer: affected}
	r := assessor(t, m)
	a, err := r.Assess(t.Context(), selfTest)
	if err != nil || a.Verdict != assess.Affected || a.Overruled != "" {
		t.Fatalf("got %+v, %v", a, err)
	}
	// what code overrules comes across too
	m.answer = func(string) (string, error) {
		return strings.Replace(must(affected("{}")), `"verdict":"affected"`, `"verdict":"not_affected"`, 1), nil
	}
	if a, err := r.Assess(t.Context(), selfTest); err != nil || a.Verdict != assess.NotSure || a.Overruled == "" || a.Claimed != assess.NotAffected {
		t.Errorf("overruled: %+v, %v", a, err)
	}
	m.answer = func(string) (string, error) { return "", errors.New("usage limit reached") }
	if _, err := r.Assess(t.Context(), selfTest); err == nil || !strings.Contains(err.Error(), "usage limit") {
		t.Errorf("a failure: %v", err)
	}
}

func must(s string, err error) string {
	if err != nil {
		panic(err)
	}
	return s
}

// Only the server may ask, and only with a CVE number.
func TestWorkersRefuse(t *testing.T) {
	m := &model{answer: affected}
	r := assessor(t, m)
	for _, tt := range []struct {
		name string
		r    Remote
		req  assess.Request
		want string
	}{
		{"no token", Remote{URL: r.URL, Client: r.Client}, selfTest, "401"},
		{"the wrong token", Remote{URL: r.URL, Token: strings.Repeat("x", 32), Client: r.Client}, selfTest, "401"},
		{"not a CVE number", *r, assess.Request{CVE: "../../etc/passwd"}, "400"},
	} {
		if _, err := tt.r.Assess(t.Context(), tt.req); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v", tt.name, err)
		}
	}
	if len(m.sent) != 0 {
		t.Errorf("Claude was asked %d times", len(m.sent))
	}
	// an assessor has no case files to give, and an investigator gives nothing else
	if _, err := r.CaseFile(t.Context(), "CVE-2026-109618"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a case file from the assessor: %v", err)
	}
	if err := (&Worker{Assessor: m, Token: "short"}).Serve(t.Context(), "127.0.0.1:0"); err == nil {
		t.Error("it started without a proper token")
	}
}

func TestSelfTest(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	s.Token = strings.Repeat("t", 32)
	if code, body := get(t, s.Handler(), "/api/v1/selftest", s.Token); code != http.StatusServiceUnavailable || !strings.Contains(body["error"].(string), "no assessor") {
		t.Errorf("without an assessor: %d, %v", code, body)
	}
	m := &model{answer: affected}
	s.Assessor = assessor(t, m)
	if code, body := get(t, s.Handler(), "/api/v1/selftest", s.Token); code != http.StatusOK || body["ok"] != true || body["verdict"] != "affected" {
		t.Errorf("passing: %d, %v", code, body)
	}
	if _, body := get(t, s.Handler(), "/healthz", ""); body["self_test"] == nil {
		t.Errorf("the health check doesn't say how it went: %v", body)
	}
	m.answer = func(string) (string, error) { return "", errors.New("Invalid API key · Please run /login") }
	if code, body := get(t, s.Handler(), "/api/v1/selftest", s.Token); code != http.StatusBadGateway || body["ok"] != false || !strings.Contains(body["error"].(string), "Invalid API key") {
		t.Errorf("a login that doesn't work: %d, %v", code, body)
	}
	// the investigator is only ever told a number
	if code, _ := get(t, s.Handler(), "/api/v1/casefile/nginx", s.Token); code != http.StatusServiceUnavailable {
		t.Errorf("without an investigator: %d", code)
	}
	s.Investigator = &Remote{URL: "http://127.0.0.1:1", Token: internalToken, Client: &http.Client{Timeout: time.Second}}
	if code, _ := get(t, s.Handler(), "/api/v1/casefile/nginx%20-x", s.Token); code != http.StatusBadRequest {
		t.Errorf("not a CVE number: %d", code)
	}
	if code, body := get(t, s.Handler(), "/api/v1/casefile/cve-2026-109618", s.Token); code != http.StatusBadGateway || body["error"] == nil {
		t.Errorf("an investigator that's down: %d, %v", code, body)
	}
}

// A self-test that fails, such as while the assessor is still starting, is tried again soon.
func TestASelfTestThatFailsIsTriedAgain(t *testing.T) {
	clock := noon
	s := newServer(t, &news{}, &clock)
	calls := make(chan struct{}, 10)
	m := &model{answer: func(in string) (string, error) {
		calls <- struct{}{}
		if len(calls) == 1 {
			return "", errors.New("connection refused")
		}
		return affected(in)
	}}
	s.Assessor = assessor(t, m)
	s.TestRetry = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, "127.0.0.1:0") }()
	deadline := time.After(5 * time.Second)
	for passed := false; !passed; {
		select {
		case <-deadline:
			t.Fatalf("not tried again: %+v", s.lastTest())
		case <-time.After(20 * time.Millisecond):
			passed = s.lastTest().OK
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("it stopped with %v", err)
	}
	if n := len(m.sent); n != 2 {
		t.Errorf("asked %d times", n)
	}
}

func TestAWorkerAnswersTheServersOwnQuestions(t *testing.T) {
	m := &model{answer: func(input string) (string, error) { return `{"names":["` + input + `"]}`, nil }}
	w := &Worker{Model: m, Token: internalToken, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "1.2.3"}
	srv := httptest.NewServer(w.Handler())
	t.Cleanup(srv.Close)
	r := Remote{URL: srv.URL, Token: internalToken, Client: srv.Client()}
	raw, err := r.Ask(t.Context(), "what is it called?", `{"type":"object"}`, "libssl3")
	if err != nil || string(raw) != `{"names":["libssl3"]}` {
		t.Fatalf("ask: %s, %v", raw, err)
	}
	wrong := Remote{URL: srv.URL, Token: strings.Repeat("x", 32), Client: srv.Client()}
	if _, err := wrong.Ask(t.Context(), "s", "{}", "i"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a question without the internal token: %v", err)
	}
	if _, err := r.Ask(t.Context(), "", "", "i"); err == nil || !strings.Contains(err.Error(), "400") {
		t.Errorf("a question without what to do: %v", err)
	}
}
