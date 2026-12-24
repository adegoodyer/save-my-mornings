package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/alert"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// FailedRuns is how many hourly runs in a row have to fail before it's a problem, so that one
// that couldn't reach the CVE list for a moment isn't.
const FailedRuns = 3

// Problems are what's wrong with smm itself: a collector that has gone quiet or is older than
// the server, runs that keep failing, a source that can't be read and Claude not answering the self-test.
func (s *Server) Problems(ctx context.Context) ([]alert.Problem, error) {
	var out []alert.Problem
	now := s.Now()
	collectors, err := s.Store.Collectors(ctx)
	if err != nil {
		return nil, err
	}
	reports, err := s.Store.Reports(ctx)
	if err != nil {
		return nil, err
	}
	versions := map[string]string{}
	for _, r := range reports {
		versions[r.Collector] = r.Version
	}
	quiet := cmpOr(s.SilentAfter, 24*time.Hour)
	for _, c := range collectors {
		if !c.Removed.IsZero() || c.Kind == store.KindUpload {
			continue // an upload only comes with a release
		}
		last := c.Seen
		if last.IsZero() {
			last = c.Joined
		}
		if now.Sub(last) > quiet {
			out = append(out, alert.Problem{
				Key:   "collector:" + c.Name,
				Title: fmt.Sprintf("%s hasn't reported since %s", c.Name, last.Format("2 January at 15:04 MST")),
				What:  "Its machine isn't being checked, so a new vulnerability on it would go unnoticed.",
				Do:    "On that machine, see what the collector says: systemctl status smm-collector, then journalctl -u smm-collector -n 50. If it was removed on purpose, run smm server remove " + c.Name,
				Since: last,
			})
		}
		if v := versions[c.Name]; older(v, s.Version) {
			out = append(out, alert.Problem{
				Key:     "version:" + c.Name + ":" + v,
				Title:   fmt.Sprintf("%s runs smm %s and the server runs %s", c.Name, v, s.Version),
				Do:      "Update it with the package from the server's release. The server never updates a collector itself.",
				Morning: true,
			})
		}
	}
	runs, err := s.Store.Runs(ctx, FailedRuns)
	if err != nil {
		return nil, err
	}
	failed := len(runs) == FailedRuns
	for _, r := range runs {
		failed = failed && r.Error != ""
	}
	if failed {
		out = append(out, alert.Problem{
			Key:   "runs",
			Title: fmt.Sprintf("the last %d hourly runs failed", FailedRuns),
			What:  "The latest said: " + runs[0].Error,
			Do:    "Look at the server's log, such as kubectl logs deploy/smm. If it can't reach the CVE list or the other sources, check that the cluster can reach the internet on port 443.",
			Since: runs[FailedRuns-1].Started,
		})
	}
	broken, err := s.brokenSources(ctx)
	if err != nil {
		return nil, err
	}
	out = append(out, broken...)
	if s.BadHeartbeat {
		out = append(out, alert.Problem{
			Key:   "heartbeat",
			Title: "the heartbeat address isn't usable, so the outside monitor isn't told",
			What:  "heartbeat.url is set but isn't an address starting with https://, so the server runs without a heartbeat.",
			Do:    "Set heartbeat.url to the monitor's https address, such as an Uptime Kuma push URL. With the chart it comes from the Secret that heartbeat.existingSecret names, under the key url.",
		})
	}
	s.mu.Lock()
	fails, t := s.testFails, s.test
	s.mu.Unlock()
	if s.Assessor != nil && fails >= 2 {
		out = append(out, alert.Problem{
			Key:   "claude",
			Title: "Claude isn't answering the server",
			What:  "The self-test failed " + strconv.Itoa(fails) + " times in a row. The latest said: " + t.Error,
			Do:    "If the login has run out or was revoked, make a new one with claude setup-token on your own machine and put it in the Secret that the chart's claude.loginSecret names. The server tries again every 5 minutes.",
			Since: t.At,
		})
	}
	return out, nil
}

var release = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

// older reports whether a collector's version is an earlier release than the server's. Builds
// that aren't releases, such as sha-1e57762, are never compared.
func older(collector, server string) bool {
	a, b := release.FindStringSubmatch(collector), release.FindStringSubmatch(server)
	if a == nil || b == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x < y
		}
	}
	return false
}

func (s *Server) problems(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Problems(r.Context())
	if err != nil {
		reply(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if ps == nil {
		ps = []alert.Problem{}
	}
	reply(w, http.StatusOK, ps)
}

// HeartbeatURL reads heartbeat.url, which is none or an https address. It never says what the value is,
// because it usually holds a token.
func HeartbeatURL(v string) (address string, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" || v == "none" {
		return "", true
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(v, " \n\t") {
		return "", false
	}
	return v, true
}

// beat contacts the outside monitor after a run that finished. The address usually holds a
// secret, such as an Uptime Kuma push token, so it never appears in an error.
func (s *Server) beat(ctx context.Context) {
	if s.Heartbeat == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Heartbeat, nil)
	if err != nil {
		s.Log.Error("the heartbeat address isn't an address")
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		s.Log.Warn("the heartbeat couldn't be sent", "error", err.Error())
		return
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 300 {
		s.Log.Warn("the heartbeat was refused", "status", strings.TrimSpace(resp.Status))
	}
}
