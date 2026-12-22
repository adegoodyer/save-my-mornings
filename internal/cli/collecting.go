package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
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

	every, look, retry time.Duration // tests make them short
	wait               string        // how long the server holds a request for questions
}

// changes are files that change when packages are installed or removed, plus the kernel's
// version. A collector reports again as soon as any of them changes.
var changes = []string{
	"/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/lib/apk/db/installed", "/var/lib/snapd/state.json", "/proc/sys/kernel/osrelease",
}

func fingerprint() string {
	var b strings.Builder
	for _, f := range changes {
		if strings.HasPrefix(f, "/proc/") {
			raw, _ := os.ReadFile(f)
			b.Write(raw)
			continue
		}
		if fi, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", f, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b.String()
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
	if err := c.remote.do(ctx, http.MethodPost, "/collector/v1/report", map[string]string{"machine": snap, "version": c.version}, nil); err != nil {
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
		if s, err := collect.ParseSetting(q.Setting); err != nil {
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
	if err := c.report(ctx); err != nil {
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
		if fp := fingerprint(); fp != seen || time.Since(last) >= every {
			err := c.report(ctx)
			switch {
			case refused(err):
				return err
			case err != nil && ctx.Err() == nil:
				c.say("couldn't report, so trying again in %s: %v", look, err)
			case err == nil:
				seen, last = fp, time.Now()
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
