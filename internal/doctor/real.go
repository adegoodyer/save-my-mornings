package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/config"
)

// ThisMachine is the real outside.
func ThisMachine() Outside { return Outside{Run: run, Reach: reach, Now: time.Now} }

func run(ctx context.Context, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = time.Second // something it started may hold on to the output
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil && ctx.Err() != nil {
		return stdout.String(), errors.New("no answer after 30 seconds")
	}
	if line := lastLine(stderr.String()); err != nil && line != "" {
		return stdout.String(), fmt.Errorf("%s: %w", line, err)
	}
	return stdout.String(), err
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func missing(err error) bool { return errors.Is(err, exec.ErrNotFound) }

func reach(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; smm)")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("no answer after 25 seconds")
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errors.New("it answered " + resp.Status)
	}
	return nil
}

var (
	email   = regexp.MustCompile(`[\w.+-]+@[\w-]+(\.[\w-]+)+`)
	address = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	host    = regexp.MustCompile(`\b([a-z0-9-]+\.)+[a-z]{2,}\b`)
)

// known are hosts that everybody's report has.
var known = []string{"github.com", "githubusercontent.com", "github.io", "claude.com", "kubernetes.io", "debian.org", "ubuntu.com", "cisa.gov", "redhat.com", "osv.dev"}

// Redact hides what's yours, so that findings can go in a bug report.
func Redact(found []Finding, p config.Profile) []Finding {
	var pairs [][2]string
	add := func(secret, name string) {
		if secret != "" && secret != "local" {
			pairs = append(pairs, [2]string{secret, name})
		}
	}
	for i, s := range p.Systems {
		n := fmt.Sprintf("system-%d", i+1)
		for _, v := range []string{s.Name, s.Cluster, s.Machine, s.Repo, s.Image} {
			add(v, n)
		}
	}
	add(p.Name, "my-profile")
	if home, err := os.UserHomeDir(); err == nil {
		add(home, "~")
	}
	add(os.Getenv("USER"), "me")
	if name, err := os.Hostname(); err == nil {
		add(name, "this-host")
	}
	// the longest first, as one name may be part of another
	slices.SortStableFunc(pairs, func(a, b [2]string) int { return len(b[0]) - len(a[0]) })
	hide := func(s string) string {
		for _, pair := range pairs {
			s = whole(pair[0]).ReplaceAllLiteralString(s, pair[1])
		}
		s = address.ReplaceAllLiteralString(email.ReplaceAllLiteralString(s, "[email]"), "[address]")
		return host.ReplaceAllStringFunc(s, func(h string) string {
			if slices.ContainsFunc(known, func(k string) bool { return h == k || strings.HasSuffix(h, "."+k) }) || strings.HasSuffix(h, ".yaml") {
				return h
			}
			return "[host]"
		})
	}
	out := make([]Finding, len(found))
	for i, f := range found {
		out[i] = Finding{hide(f.Area), f.State, hide(f.Text), hide(f.Fix)}
	}
	return out
}

// whole matches a name on its own: a system called "web" isn't in "website".
func whole(name string) *regexp.Regexp {
	q := regexp.QuoteMeta(name)
	if regexp.MustCompile(`^\w`).MatchString(name) {
		q = `\b` + q
	}
	if regexp.MustCompile(`\w$`).MatchString(name) {
		q += `\b`
	}
	return regexp.MustCompile(q)
}
