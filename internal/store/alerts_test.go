package store

import (
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

func TestAlertsAreRemembered(t *testing.T) {
	s, _ := open(t)
	ctx := t.Context()
	web := Spot{CVE: "CVE-2031-1", System: "web"}
	db := Spot{CVE: "CVE-2031-1", System: "db"}
	if err := s.Alert(ctx, []Alerted{{Spot: web, Urgency: assess.Soon, Sent: noon}, {Spot: db, Urgency: assess.Soon, Sent: noon}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Alert(ctx, []Alerted{{Spot: web, Urgency: assess.Urgent, Fix: "1.2.4", Sent: noon.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Alerted(ctx)
	if err != nil || len(got) != 2 || got[web].Urgency != assess.Urgent || got[web].Fix != "1.2.4" || !got[web].Sent.Equal(noon.Add(time.Hour)) {
		t.Fatalf("alerted: %+v, %v", got, err)
	}
	if err := s.Forget(ctx, []Spot{db}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Alerted(ctx); len(got) != 1 {
		t.Errorf("forgotten: %+v", got)
	}
	if v, err := s.State(ctx, "alerts.started"); err != nil || v != "" {
		t.Errorf("unset state: %q, %v", v, err)
	}
	if err := s.SetState(ctx, "alerts.started", "yes"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetState(ctx, "alerts.started", "again"); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.State(ctx, "alerts.started"); v != "again" {
		t.Errorf("state: %q", v)
	}
}
