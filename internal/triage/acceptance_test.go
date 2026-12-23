package triage

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/alert"
	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// These follow a CVE from the day's news to Slack, as the server does every hour. Their numbers
// are the acceptance tests' in docs/03-user-acceptance-tests.md.

// slack keeps what would have been sent.
type slack struct{ got []alert.Message }

func (s *slack) Send(_ context.Context, m alert.Message) error {
	s.got = append(s.got, m)
	return nil
}

// hourly is a server's hour: a check and then its alerts.
type hourly struct {
	*lab
	box   *slack
	clock time.Time
	a     *alert.Alerter
}

func newHourly(t *testing.T) *hourly {
	h := &hourly{lab: newLab(t), box: &slack{}, clock: noon}
	h.a = h.alerter(h.st)
	h.hour() // the first run's summary
	return h
}

func (h *hourly) alerter(st *store.Store) *alert.Alerter {
	return &alert.Alerter{Store: st, Sender: h.box, Now: func() time.Time { return h.clock },
		Settings: alert.Settings{On: []assess.Urgency{assess.Urgent, assess.Soon}, WakeUrgent: true, Quiet: true, From: 22 * 60, Until: 7 * 60, Location: time.UTC}}
}

// hour checks and gives the headings of what was sent.
func (h *hourly) hour() string {
	h.t.Helper()
	h.check(h.clock)
	if err := h.a.Run(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, m := range h.box.got {
		out = append(out, m.Heading)
	}
	h.box.got = nil
	return strings.Join(out, " | ")
}

func (h *hourly) expect(what, want string) {
	h.t.Helper()
	if got := h.hour(); got != want {
		h.t.Errorf("%s: sent %q, want %q", what, got, want)
	}
}

// publish adds a CVE to the news that came out some time before now.
func (h *hourly) publish(id, product string, ago time.Duration, exploit assess.Exploit) {
	h.feed.records = append(h.feed.records, about(id, product, noon.Sub(h.clock.Add(-ago)), ""))
	if h.feed.known == nil {
		h.feed.known = map[string]assess.Exploit{}
	}
	h.feed.known[id] = exploit
}

// 2.4: one message within two hours of the CVE being published, then nothing.
func TestANewUrgentCVEIsSentOnce(t *testing.T) {
	h := newHourly(t)
	h.clock = noon.Add(time.Hour)
	h.publish("CVE-2031-1001", "nginx", 50*time.Minute, assess.Confirmed)
	h.expect("the next hourly run", "smm: urgent, nginx on 1 system")
	h.clock = h.clock.Add(time.Hour)
	h.expect("the run after", "")

	// the list can be late: a CVE that came out just after a run is sent by the next one
	h.publish("CVE-2031-1002", "nginx", -time.Minute, assess.Confirmed)
	h.expect("before it's published", "")
	h.clock = h.clock.Add(time.Hour)
	h.expect("within the hour", "smm: urgent, nginx on 1 system")
}

// 2.5: what affects nothing sends nothing. It's still written down when something was looked at.
func TestWhatAffectsNothingIsQuietButKept(t *testing.T) {
	h := newHourly(t)
	h.model.answer = func(in string) string { return allClear("package", in) }
	h.clock = noon.Add(time.Hour)
	h.publish("CVE-2031-1001", "nginx", 10*time.Minute, assess.Confirmed)
	h.expect("the next hourly run", "")
	vs, err := h.st.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h.lab.expect("what's written down", vs, "CVE-2031-1001 web not_affected")
}

// 2.6: exposed with no exploit known is an alert, in the morning. An exploit makes a second one,
// unless it was fixed first.
func TestAnExploitIsASecondMessageUnlessItsFixed(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		h := newHourly(t)
		h.clock = noon.Add(time.Hour)
		h.publish("CVE-2031-1001", "nginx", 10*time.Minute, assess.NoneKnown)
		h.expect("in the day", "")
		h.clock = noon.Add(20 * time.Hour) // 08:00
		h.expect("the next morning", "smm: 1 piece of software to look at soon")
		want := "smm: urgent, nginx on 1 system"
		if fixed {
			h.sys["web"][0].Inventory.Packages[0].Name = "curl" // nginx was removed
			want = ""
		}
		h.clock = h.clock.Add(time.Hour)
		h.feed.known["CVE-2031-1001"] = assess.Confirmed
		h.expect(fmt.Sprintf("an exploit, fixed %t", fixed), want)
	}
}

// 2.8: urgent ones get through quiet hours and the rest wait until they end.
func TestQuietHoursHoldAllButUrgent(t *testing.T) {
	h := newHourly(t)
	h.clock = noon.Add(11 * time.Hour) // 23:00
	h.publish("CVE-2031-1001", "nginx", 10*time.Minute, assess.NoneKnown)
	h.expect("soon at night", "")
	h.publish("CVE-2031-1002", "nginx", 5*time.Minute, assess.Confirmed)
	h.clock = h.clock.Add(time.Hour)
	h.expect("urgent at night", "smm: urgent, nginx on 1 system")
	h.clock = noon.Add(19*time.Hour + time.Minute)
	h.expect("when they end", "smm: 1 piece of software to look at soon")
}

// 2.12: a server that starts again carries on from its database.
func TestANewServerDoesntRepeatAnAlert(t *testing.T) {
	h, dir := newHourly(t), t.TempDir()
	open := func() {
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		h.st, h.a = st, h.alerter(st)
	}
	open()
	h.expect("the first run", "smm will send its alerts here")
	h.clock = noon.Add(time.Hour)
	h.publish("CVE-2031-1001", "nginx", 10*time.Minute, assess.Confirmed)
	h.expect("before", "smm: urgent, nginx on 1 system")
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	open()
	t.Cleanup(func() { _ = h.st.Close() })
	vs, err := h.st.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h.lab.expect("its history", vs, "CVE-2031-1001 web affected")
	h.clock = h.clock.Add(time.Hour)
	h.expect("after it starts again", "")
}

// 2.15: eleven faults in one piece of software are one urgent message. The rest of the day's
// are one message in the morning.
func TestElevenFaultsAreOneMessage(t *testing.T) {
	h := newHourly(t)
	h.clock = noon.Add(time.Hour)
	for i := range 11 {
		h.publish(fmt.Sprintf("CVE-2031-10%02d", i), "nginx", 10*time.Minute, assess.Confirmed)
	}
	h.expect("eleven at once", "smm: urgent, nginx on 1 system")
	for i := range 5 {
		h.clock = h.clock.Add(time.Hour)
		h.publish(fmt.Sprintf("CVE-2031-20%02d", i), "nginx", 10*time.Minute, assess.NoneKnown)
		h.expect("spread over the day", "")
	}
	h.clock = noon.Add(20 * time.Hour)
	h.expect("the next morning", "smm: 1 piece of software to look at soon")
	h.clock = h.clock.Add(time.Hour)
	h.expect("later that morning", "")
}
