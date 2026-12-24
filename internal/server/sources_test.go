package server

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestABrokenSourceIsAProblem(t *testing.T) {
	clock := noon
	n := &news{}
	s := newServer(t, n, &clock)
	down := errors.New("connection refused")
	var answers map[string]error
	s.Answers = func() map[string]error { return answers }
	run := func(a map[string]error) string {
		t.Helper()
		answers = a
		_, _ = s.Once(t.Context())
		clock = clock.Add(time.Hour)
		ps, err := s.Problems(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, p := range ps {
			keys = append(keys, p.Key)
			if strings.HasPrefix(p.Key, "source:") && (!strings.Contains(p.What, "connection refused") || !strings.Contains(p.Do, "https://api.osv.dev") || !p.Since.Equal(noon)) {
				t.Errorf("it says what's missed and what to do: %+v", p)
			}
		}
		return strings.Join(keys, " ")
	}
	broken := map[string]error{"api.osv.dev": down, "www.cisa.gov": nil, "blog.example.com": down}
	const osv = "source:api.osv.dev"
	for i, step := range []struct {
		answers map[string]error
		news    error
		want    string
	}{
		{broken, nil, ""},
		{broken, nil, ""},
		{nil, nil, ""}, // its copy was fresh, so nothing was asked
		{broken, nil, osv},
		{broken, down, osv}, // a run that fails doesn't make it look fixed
		{broken, down, osv},
		{map[string]error{"api.osv.dev": down, "www.cisa.gov": down}, down, "runs " + osv}, // nor adds others
		{map[string]error{"api.osv.dev": nil}, nil, ""},
		{broken, nil, ""}, // counts from the start again
	} {
		n.down = step.news
		if got := run(step.answers); got != step.want {
			t.Errorf("run %d: %q, want %q", i+1, got, step.want)
		}
		if i == 1 { // a restart carries on counting
			again := newServer(t, n, &clock)
			again.Store, again.Answers = s.Store, s.Answers
			s = again
		}
	}
}
