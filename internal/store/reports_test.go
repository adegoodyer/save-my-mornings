package store

import (
	"errors"
	"testing"
	"time"
)

func TestReportsAndQuestions(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	for i, name := range []string{"web", "db"} {
		if err := s.Invite(ctx, name, "code-"+name, noon, noon.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Join(ctx, "code-"+name, "key-"+name, noon.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Report(ctx, Report{Collector: "web", At: noon, Version: "1", Machine: "first"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Report(ctx, Report{Collector: "web", At: noon.Add(time.Hour), Version: "2", Machine: "second"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Report(ctx, Report{Collector: "db", At: noon, Version: "1", Machine: "db's"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Reports(ctx)
	if err != nil || len(got) != 2 || got[1].Collector != "web" || got[1].Machine != "second" || !got[1].At.Equal(noon.Add(time.Hour)) {
		t.Fatalf("the latest report of each: %+v, %v", got, err)
	}

	id, err := s.Ask(ctx, "web", "nginx server_tokens", noon)
	if err != nil {
		t.Fatal(err)
	}
	if w, err := s.Waiting(ctx, "web", noon.Add(-time.Minute)); err != nil || len(w) != 1 || w[0].Setting != "nginx server_tokens" {
		t.Fatalf("waiting: %+v, %v", w, err)
	}
	if w, _ := s.Waiting(ctx, "db", noon.Add(-time.Minute)); len(w) != 0 {
		t.Errorf("another collector's question: %+v", w)
	}
	if err := s.Answer(ctx, "db", id, "{}", "", noon); !errors.Is(err, ErrAnswered) {
		t.Errorf("answered by the wrong collector: %v", err)
	}
	if err := s.Answer(ctx, "web", id, `{"Kind":"setting"}`, "", noon.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.Answer(ctx, "web", id, "{}", "", noon.Add(2*time.Second)); !errors.Is(err, ErrAnswered) {
		t.Errorf("answered twice: %v", err)
	}
	q, err := s.Asked(ctx, id)
	if err != nil || q.Fact != `{"Kind":"setting"}` || q.Answered.IsZero() {
		t.Errorf("asked: %+v, %v", q, err)
	}
	if w, _ := s.Waiting(ctx, "web", noon.Add(-time.Minute)); len(w) != 0 {
		t.Errorf("an answered question is still waiting: %+v", w)
	}

	if _, err := s.Ask(ctx, "db", "mysql bind_address", noon); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, "db", noon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Reports(ctx); len(got) != 1 || got[0].Collector != "web" {
		t.Errorf("a removed collector's machine is still reported: %+v", got)
	}
	if w, _ := s.Waiting(ctx, "db", noon.Add(-time.Minute)); len(w) != 0 {
		t.Errorf("a removed collector still has questions: %+v", w)
	}

	if _, err := s.Ask(ctx, "web", "redis bind", noon.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Asked(ctx, id); !errors.Is(err, ErrAnswered) {
		t.Errorf("a question over a day old is kept: %v", err)
	}
}

func TestARunKeepsItsQuestionCount(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	id, err := s.Start(ctx, noon, noon.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := s.Call(ctx, id, 0, noon); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Finish(Run{ID: id, Started: noon, Since: noon.Add(-time.Hour), Finished: noon.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	runs, err := s.Runs(ctx, 1)
	if err != nil || len(runs) != 1 || runs[0].Calls != 3 {
		t.Errorf("runs: %+v, %v", runs, err)
	}
}
