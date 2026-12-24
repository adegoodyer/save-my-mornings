package alert

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// London, so that quiet hours are read in a time zone that isn't UTC in summer.
var london, _ = time.LoadLocation("Europe/London")

// inbox keeps what would have gone to Slack.
type inbox struct {
	mu   sync.Mutex
	got  []Message
	fail error
}

func (b *inbox) Send(_ context.Context, m Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail != nil {
		return b.fail
	}
	b.got = append(b.got, m)
	return nil
}

func (b *inbox) take() []Message {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.got
	b.got = nil
	return out
}

type lab struct {
	t     *testing.T
	st    *store.Store
	box   *inbox
	clock time.Time
	a     *Alerter
}

func newLab(t *testing.T) *lab {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	l := &lab{t: t, st: st, box: &inbox{}, clock: time.Date(2031, 7, 10, 12, 0, 0, 0, london)}
	l.a = &Alerter{Store: st, Sender: l.box, Now: func() time.Time { return l.clock }, Version: "1.2.3",
		Settings: Settings{On: []assess.Urgency{assess.Urgent, assess.Soon}, WakeUrgent: true, Quiet: true, From: 22 * 60, Until: 7 * 60, Location: london}}
	return l
}

// verdict saves one verdict as a check would.
func (l *lab) verdict(cve, system, software string, v assess.Verdict, u assess.Urgency, fix string) {
	l.t.Helper()
	detail, _ := json.Marshal(map[string]string{"reason": "because <!channel> said so", "fix": "upgrade " + software})
	_, err := l.st.Save(l.t.Context(), store.CVE{ID: cve, Title: "a fault in " + software, Published: "2031-07-01", Record: "r"},
		[]store.Verdict{{CVE: cve, System: system, Source: system, Verdict: v, Urgency: u, Software: software, Packages: software + " 1.0", Fix: fix, Detail: detail}}, l.clock)
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) run() []Message {
	l.t.Helper()
	if err := l.a.Run(l.t.Context()); err != nil {
		l.t.Fatal(err)
	}
	return l.box.take()
}

// whole is everything a message says, each part on a line of its own.
func whole(m Message) string {
	out := append([]string{}, m.Lines...)
	for _, it := range m.Items {
		var cves []string
		for _, c := range it.CVEs {
			cves = append(cves, strings.TrimSpace(c.ID+" "+c.Title))
		}
		out = append(out, strings.Join([]string{it.Title, it.Urgency, it.On}, "|"), strings.Join(cves, ", "))
		for _, f := range it.Fields {
			out = append(out, f.Label+": "+f.Text)
		}
	}
	return strings.Join(append(out, m.Notes...), "\n")
}

func headings(ms []Message) string {
	var h []string
	for _, m := range ms {
		h = append(h, m.Heading)
	}
	return strings.Join(h, " | ")
}

func TestTheFirstRunSendsOneSummary(t *testing.T) {
	l := newLab(t)
	l.verdict("CVE-2031-1", "web", "curl", assess.Affected, assess.Urgent, "")
	l.verdict("CVE-2031-1", "db", "curl", assess.Affected, assess.Urgent, "")
	l.verdict("CVE-2031-2", "web", "sudo", assess.Affected, assess.Soon, "")
	l.verdict("CVE-2031-3", "web", "zlib", assess.Affected, assess.Later, "")
	got := l.run()
	if len(got) != 1 || got[0].Heading != "smm will send its alerts here" || len(got[0].Items) != 2 ||
		!strings.Contains(whole(got[0]), "curl|urgent|db, web\nCVE-2031-1\nWhy: because") || !strings.Contains(whole(got[0]), "sudo|soon|web\nCVE-2031-2") {
		t.Fatalf("first: %+v", got)
	}
	if got := l.run(); len(got) != 0 {
		t.Errorf("what was in the summary is sent again: %s", headings(got))
	}

	empty := newLab(t)
	if got := empty.run(); len(got) != 1 || !strings.Contains(got[0].Lines[0], "Nothing needs you") {
		t.Errorf("with nothing open: %+v", got)
	}

	partly := newLab(t)
	id, err := partly.st.Start(t.Context(), partly.clock, partly.clock)
	if err == nil {
		err = partly.st.Finish(store.Run{ID: id, Started: partly.clock, Finished: partly.clock, Gaps: []string{"OSV couldn't be read"}})
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := partly.run(); len(got) != 1 || strings.Contains(got[0].Lines[0], "Nothing needs you") || !strings.Contains(got[0].Lines[0], "smm server status") {
		t.Errorf("when the check couldn't read everything: %+v", got)
	}
}

func TestUrgentIsSentOnceForEachPieceOfSoftware(t *testing.T) {
	l := newLab(t)
	l.run() // the summary
	l.verdict("CVE-2031-1", "web", "curl", assess.Affected, assess.Urgent, "")
	l.verdict("CVE-2031-2", "db", "curl", assess.Affected, assess.Urgent, "")
	l.verdict("CVE-2031-3", "web", "openssl", assess.Affected, assess.Urgent, "")
	got := l.run()
	if headings(got) != "Urgent: curl on 2 systems | Urgent: openssl on web" {
		t.Fatalf("urgent: %s", headings(got))
	}
	m := got[0]
	if m.Command != "smm explain CVE-2031-1" || !strings.Contains(whole(m), "||db, web\nCVE-2031-1 a fault in curl, CVE-2031-2 a fault in curl\nWhy: ") || !strings.Contains(whole(m), "Fix: upgrade curl") {
		t.Errorf("message: %+v", m)
	}
	if got := l.run(); len(got) != 0 {
		t.Errorf("sent twice: %s", headings(got))
	}

	l.verdict("CVE-2031-1", "web", "curl", assess.Affected, assess.Urgent, "8.24.0-r0")
	if got := l.run(); headings(got) != "Urgent: curl on web" {
		t.Errorf("a fix arrived: %s", headings(got))
	}
}

func TestSoonWaitsForTheMorning(t *testing.T) {
	l := newLab(t)
	l.run() // the summary, at noon
	l.verdict("CVE-2031-1", "web", "sudo", assess.Affected, assess.Soon, "")
	if got := l.run(); len(got) != 0 {
		t.Fatalf("soon went out before the morning: %s", headings(got))
	}
	l.clock = time.Date(2031, 7, 11, 3, 0, 0, 0, london) // quiet hours
	if got := l.run(); len(got) != 0 {
		t.Fatalf("during quiet hours: %s", headings(got))
	}
	l.clock = time.Date(2031, 7, 11, 7, 5, 0, 0, london)
	got := l.run()
	if headings(got) != "1 piece of software to look at soon" || !strings.Contains(whole(got[0]), "sudo||web\nCVE-2031-1") {
		t.Fatalf("the morning message: %+v", got)
	}
	l.clock = l.clock.Add(time.Hour)
	if got := l.run(); len(got) != 0 {
		t.Errorf("a second morning message the same day: %s", headings(got))
	}

	// it becomes urgent: that's sent at once, though it was sent as soon before
	l.verdict("CVE-2031-1", "web", "sudo", assess.Affected, assess.Urgent, "")
	if got := l.run(); headings(got) != "Urgent: sudo on web" {
		t.Errorf("more urgent: %s", headings(got))
	}
	// and it's fixed: the next morning says so
	l.verdict("CVE-2031-1", "web", "sudo", assess.NotAffected, assess.Fine, "")
	l.clock = time.Date(2031, 7, 12, 7, 1, 0, 0, london)
	got = l.run()
	if headings(got) != "Nothing new needs you" || !strings.Contains(whole(got[0]), "1 entry that you were told about has been fixed") {
		t.Errorf("closed: %+v", got)
	}
	l.clock = time.Date(2031, 7, 13, 7, 1, 0, 0, london)
	if got := l.run(); len(got) != 0 {
		t.Errorf("a morning with nothing to say still sent: %s", headings(got))
	}
}

func TestQuietHoursAndWhatsSent(t *testing.T) {
	l := newLab(t)
	l.a.WakeUrgent = false
	l.run()
	l.clock = time.Date(2031, 7, 10, 23, 30, 0, 0, london)
	l.verdict("CVE-2031-1", "web", "curl", assess.Affected, assess.Urgent, "")
	if got := l.run(); len(got) != 0 {
		t.Fatalf("urgent woke you when alerts.wake_for is none: %s", headings(got))
	}
	l.clock = time.Date(2031, 7, 11, 7, 0, 0, 0, london)
	if got := l.run(); headings(got) != "Urgent: curl on web" {
		t.Errorf("held until quiet hours end: %s", headings(got))
	}

	l.a.WakeUrgent = true
	l.clock = time.Date(2031, 7, 11, 23, 30, 0, 0, london)
	l.verdict("CVE-2031-2", "web", "openssl", assess.Affected, assess.Urgent, "")
	if got := l.run(); headings(got) != "Urgent: openssl on web" {
		t.Errorf("urgent at night: %s", headings(got))
	}

	l.a.On = []assess.Urgency{assess.Urgent}
	l.clock = time.Date(2031, 7, 12, 9, 0, 0, 0, london)
	l.verdict("CVE-2031-3", "web", "sudo", assess.Affected, assess.Soon, "")
	if got := l.run(); len(got) != 0 {
		t.Errorf("soon when alerts.on is only urgent: %s", headings(got))
	}

	l.verdict("CVE-2031-4", "web", "vim", assess.Affected, assess.Urgent, "")
	if err := l.st.Mute(t.Context(), []store.Verdict{{CVE: "CVE-2031-4", System: "web"}}, l.clock.Add(48*time.Hour), "no fix yet", l.clock); err != nil {
		t.Fatal(err)
	}
	if got := l.run(); len(got) != 0 {
		t.Errorf("a muted one was sent: %s", headings(got))
	}
}

func TestAFailedSendIsTriedAgain(t *testing.T) {
	l := newLab(t)
	l.run()
	l.verdict("CVE-2031-1", "web", "curl", assess.Affected, assess.Urgent, "")
	l.box.fail = context.DeadlineExceeded
	if err := l.a.Run(t.Context()); err == nil {
		t.Fatal("a failed send should be an error")
	}
	l.box.fail = nil
	if got := l.run(); headings(got) != "Urgent: curl on web" {
		t.Errorf("not sent after the failure: %s", headings(got))
	}
}

func TestProblemsWithSmmItselfAreSentOnce(t *testing.T) {
	l := newLab(t)
	var open []Problem
	l.a.Problems = func(context.Context) ([]Problem, error) { return open, nil }
	l.run() // the summary
	quiet := Problem{Key: "collector:web", Title: "web hasn't reported since 9 July", What: "Its machine isn't being checked.", Do: "see what the collector says"}
	open = []Problem{quiet}
	got := l.run()
	if headings(got) != "smm needs attention: web hasn't reported since 9 July" || !strings.Contains(whole(got[0]), "To fix it: see what the collector says") {
		t.Fatalf("a problem: %+v", got)
	}
	if got := l.run(); len(got) != 0 {
		t.Errorf("sent twice: %s", headings(got))
	}

	// a new one at night waits, as does saying the first is fixed
	l.clock = time.Date(2031, 7, 11, 2, 0, 0, 0, london)
	open = []Problem{{Key: "claude", Title: "Claude isn't answering the server", Do: "make a new login"}}
	if got := l.run(); len(got) != 0 {
		t.Errorf("woke you for smm itself: %s", headings(got))
	}
	l.clock = time.Date(2031, 7, 11, 7, 5, 0, 0, london)
	got = l.run()
	if !strings.Contains(headings(got), "smm needs attention: Claude isn't answering the server") || !strings.Contains(headings(got), "Resolved: web hasn't reported since 9 July") {
		t.Errorf("after quiet hours: %s", headings(got))
	}

	// one that can wait goes in the next morning message
	open = []Problem{{Key: "version:web:1.0.0", Title: "web runs smm 1.0.0 and the server runs 1.2.0", Do: "update it", Morning: true}}
	if got := l.run(); headings(got) != "Resolved: Claude isn't answering the server" { // Claude's has stopped while the new one waits
		t.Errorf("a morning one went out at once: %s", headings(got))
	}
	l.clock = time.Date(2031, 7, 12, 7, 1, 0, 0, london)
	got = l.run()
	if headings(got) != "A note about smm itself" || !strings.Contains(whole(got[0]), "smm itself: web runs smm 1.0.0") {
		t.Errorf("the morning message: %+v", got)
	}
	l.clock = time.Date(2031, 7, 13, 7, 1, 0, 0, london)
	if got := l.run(); len(got) != 0 {
		t.Errorf("a morning one was sent again: %s", headings(got))
	}
	open = nil
	if got := l.run(); len(got) != 0 {
		t.Errorf("a morning one that stopped shouldn't need a message: %s", headings(got))
	}
}
