package investigate

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type sites func(r *http.Request) (*http.Response, error)

func (s sites) RoundTrip(r *http.Request) (*http.Response, error) { return s(r) }

func TestWhichSitesAnswered(t *testing.T) {
	w := NewWeb(t.TempDir(), 0)
	w.client.Transport = sites(func(r *http.Request) (*http.Response, error) {
		answer := func(code int, body io.Reader) (*http.Response, error) {
			return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{}, Body: io.NopCloser(body), Request: r}, nil
		}
		switch r.URL.Host + r.URL.Path {
		case "down.example/a", "mixed.example/a":
			return nil, errors.New("connection refused")
		case "busy.example/a":
			return answer(http.StatusServiceUnavailable, strings.NewReader(""))
		case "missing.example/a":
			return answer(http.StatusNotFound, strings.NewReader(""))
		case "cut.example/a":
			return answer(http.StatusOK, io.MultiReader(strings.NewReader("half"), broken{}))
		}
		return answer(http.StatusOK, strings.NewReader("ok"))
	})
	for _, a := range []string{"down.example/a", "mixed.example/a", "mixed.example/b", "mixed.example/a", "busy.example/a", "missing.example/a", "cut.example/a"} {
		_, _ = w.Get(t.Context(), "https://"+a)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	_, _ = w.Get(stopped, "https://down.example/other")

	got := w.Answers()
	for host, want := range map[string]string{"down.example": "connection refused", "mixed.example": "", "busy.example": "busy.example answered", "missing.example": "", "cut.example": "unexpected EOF"} {
		err, asked := got[host]
		if !asked || (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", host, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "https://") {
			t.Errorf("%s: an address in %v", host, err)
		}
	}
	if _, err := w.Get(t.Context(), "https://mixed.example/b"); err != nil || len(w.Answers()) != 0 {
		t.Errorf("a fresh copy counted as an answer: %v", err)
	}
}

type broken struct{}

func (broken) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
