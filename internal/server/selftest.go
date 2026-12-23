package server

import (
	"context"
	"fmt"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// selfTest is a made-up system with an answer that's known: PHP2Shell on PHP 7.3 from a packager
// whose changelog names the fix. It's affected, as it's one build short of the fix. A verdict
// that's wrong, or none, means that Claude or its login doesn't work.
var selfTest = assess.Request{
	CVE: "CVE-2026-109618",
	Documents: []assess.Document{
		{ID: "cve-record", Trust: assess.Vendor, Text: "CVE-2026-109618: RCE via OOM corruption in PHP. A remote attacker can corrupt " +
			"PHP's memory when a request runs out of memory, and run code. Affected: PHP 8.2 before 8.2.35, 8.3 before 8.3.36, " +
			"8.4 before 8.4.27 and 8.5 before 8.5.12."},
		{ID: "sury-changelog", Trust: assess.Distribution, Text: "php7.3 (7.3.33-35) unstable; urgency=medium\n" +
			"  * Backported from 8.2.35\n   + [CVE-2026-109618, CVE-2026-109619]: Avoid state corruption via bailout."},
	},
	Facts: []assess.Fact{
		{Kind: "package", Text: "php7.3-fpm 7.3.33-34+debsuryorg12.1+1 (from packages.sury.org)"},
		{Kind: "process", Text: "php-fpm7.3 is running"},
		{Kind: "exposure", Text: "Ingress shop.example.com routes to it through nginx"},
	},
}

// SelfTest is how the last self-test went.
type SelfTest struct {
	At      time.Time      `json:"at"`
	OK      bool           `json:"ok"`
	Verdict assess.Verdict `json:"verdict,omitempty"`
	Error   string         `json:"error,omitempty"`
	Seconds float64        `json:"seconds"`
}

// Test sends the made-up system through the assessor.
func (s *Server) Test(ctx context.Context) SelfTest {
	start := s.Now()
	t := SelfTest{At: start}
	a, err := s.Assessor.Assess(ctx, selfTest)
	t.Seconds = s.Now().Sub(start).Seconds()
	switch {
	case err != nil:
		t.Error = err.Error()
	case a.Verdict != assess.Affected:
		t.Verdict, t.Error = a.Verdict, fmt.Sprintf("it should be affected, but it's %s: %s %s", a.Verdict, a.Reason, a.Overruled)
	default:
		t.Verdict, t.OK = a.Verdict, true
	}
	s.mu.Lock()
	s.test = t
	if t.OK {
		s.testFails = 0
	} else {
		s.testFails++
	}
	s.mu.Unlock()
	return t
}

func (s *Server) lastTest() SelfTest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.test
}
