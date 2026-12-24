package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/server"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

// collecting is smm collector run: it reports what the machine runs and answers the server.
type collecting struct {
	remote  remote
	version string
	say     func(format string, a ...any)
	machine collect.Machines
	// snapshot reads the machine: the machine script, unless a test says otherwise
	snapshot func(context.Context) (string, error)
	docker   *collect.Docker // the containers too, with --docker
	// cluster reads the cluster it runs in instead of a machine, with --cluster
	cluster func(context.Context) (collect.Cluster, error)

	every, look, retry time.Duration // tests make them short
	wait               string        // how long the server holds a request for questions
}

// changes are what changes when packages are installed or removed, plus the kernel's version. A
// collector reports again as soon as any of them changes. A folder counts by the names in it: snaps
// are watched by /var/lib/snapd/snaps, which has a file for each one installed, because snapd
// rewrites its state.json whenever it's asked, which the collector's own snap list does.
var changes = []string{
	"/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/lib/apk/db/installed", "/var/lib/snapd/snaps/", "/proc/sys/kernel/osrelease",
}

func fingerprint() string { return fingerprintUnder("/") }

// fingerprintUnder is fingerprint with the paths under root, for tests.
func fingerprintUnder(root string) string {
	var b strings.Builder
	for _, f := range changes {
		path := filepath.Join(root, f)
		switch {
		case strings.HasPrefix(f, "/proc/"):
			raw, _ := os.ReadFile(path)
			b.Write(raw)
		case strings.HasSuffix(f, "/"):
			if entries, err := os.ReadDir(path); err == nil {
				fmt.Fprintf(&b, "%s", f)
				for _, e := range entries {
					fmt.Fprintf(&b, " %s", e.Name())
				}
				b.WriteString("\n")
			}
		default:
			if fi, err := os.Stat(path); err == nil {
				fmt.Fprintf(&b, "%s %d %d\n", f, fi.Size(), fi.ModTime().UnixNano())
			}
		}
	}
	return b.String()
}

// prepare gives something that changes when there's news, with the report to send then.
func (c *collecting) prepare(ctx context.Context) (news string, report func(context.Context) error, err error) {
	if c.cluster == nil {
		news = fingerprint()
		if c.docker != nil {
			news += c.docker.Fingerprint(ctx)
		}
		return news, c.report, nil
	}
	found, err := c.cluster(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("the cluster: %w", err)
	}
	return found.Digest(), func(ctx context.Context) error {
		body := map[string]any{"cluster": server.Containers{Containers: found.Systems, Gaps: found.Gaps}, "version": c.version}
		if err := c.remote.do(ctx, http.MethodPost, "/collector/v1/report", body, nil); err != nil {
			return err
		}
		c.say("reported this cluster to %s, with %d systems", c.remote.server, len(found.Systems))
		return nil
	}, nil
}

func (c *collecting) report(ctx context.Context) error {
	read := c.snapshot
	if read == nil {
		read = c.machine.Snapshot
	}
	snap, err := read(ctx)
	if err != nil {
		return err
	}
	body := map[string]any{"machine": snap, "version": c.version}
	if c.docker != nil {
		cs := server.Containers{}
		invs, gaps, err := c.docker.Containers(ctx)
		if err != nil {
			gaps = append(gaps, err.Error())
		}
		cs.Containers, cs.Gaps = invs, gaps
		if cs.Containers == nil {
			cs.Containers = []collect.Inventory{}
		}
		body["docker"] = cs
	}
	if err := c.remote.do(ctx, http.MethodPost, "/collector/v1/report", body, nil); err != nil {
		return err
	}
	c.say("reported this machine to %s", c.remote.server)
	return nil
}

// answer takes the server's questions and answers them, only ever from the fixed checks.
func (c *collecting) answer(ctx context.Context, wait string) error {
	var got struct{ Questions []store.Question }
	if err := c.remote.do(ctx, http.MethodGet, "/collector/v1/questions?wait="+wait, nil, &got); err != nil {
		return err
	}
	for _, q := range got.Questions {
		body := map[string]any{}
		if c.cluster != nil {
			body["error"] = "a cluster's collector doesn't look inside containers"
		} else if s, err := collect.ParseSetting(q.Setting); err != nil {
			body["error"] = err.Error()
		} else if fact, err := c.machine.Setting(ctx, "", s); err != nil {
			body["error"] = err.Error()
		} else {
			body["fact"] = assess.Fact{Kind: fact.Kind, Text: fact.Text}
		}
		if err := c.remote.do(ctx, http.MethodPost, fmt.Sprintf("/collector/v1/answers/%d", q.ID), body, nil); err != nil && refused(err) {
			return err
		} else if err != nil {
			c.say("couldn't answer about %s: %v", q.Setting, err)
			continue
		}
		c.say("answered about %s", q.Setting)
	}
	return nil
}

func (c *collecting) once(ctx context.Context) error {
	_, report, err := c.prepare(ctx)
	if err != nil {
		return err
	}
	if err := report(ctx); err != nil {
		return err
	}
	return c.answer(ctx, "0s")
}

// run keeps going until ctx ends or the server says it doesn't know this collector any more.
func (c *collecting) run(ctx context.Context) error {
	every, look, retry := cmpDur(c.every, 24*time.Hour), cmpDur(c.look, 15*time.Minute), cmpDur(c.retry, 30*time.Second)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		for ctx.Err() == nil {
			err := c.answer(ctx, cmpOr(c.wait, "50s"))
			if refused(err) {
				cancel(err)
				return
			}
			if err != nil && ctx.Err() == nil {
				c.say("couldn't ask the server for questions, so trying again in %s: %v", retry, err)
				sleep(ctx, retry)
			}
		}
	}()

	var last time.Time
	seen := ""
	tick := time.NewTicker(look)
	defer tick.Stop()
	for {
		news, report, err := c.prepare(ctx)
		if err == nil && (news != seen || time.Since(last) >= every) {
			if err = report(ctx); err == nil {
				seen, last = news, time.Now()
			}
		}
		if err != nil {
			switch {
			case refused(err):
				return err
			case ctx.Err() == nil:
				c.say("couldn't report, so trying again in %s: %v", look, err)
			}
		}
		select {
		case <-ctx.Done():
			if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case <-tick.C:
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func cmpDur(d, or time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return or
}
