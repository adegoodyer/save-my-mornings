package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// Reader is how a check on the server reads systems: from what their collectors reported. A
// setting is the one thing it has to ask for, by leaving the collector a question.
type Reader struct {
	Store *store.Store
	Now   func() time.Time
	Wait  time.Duration // for an answer: 10 minutes when 0
	Stale time.Duration // a report older than this isn't used: 3 days when 0
	Poll  time.Duration // how often to look for an answer: a second when 0
}

var _ triage.Reader = Reader{}

// Read gives the machine as its collector last reported it.
func (r Reader) Read(ctx context.Context, s config.System) ([]triage.Found, []string, error) {
	rep, err := r.Store.LatestReport(ctx, s.Collector)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, fmt.Errorf("%s's collector hasn't reported yet", s.Name)
	} else if err != nil {
		return nil, nil, err
	}
	if rep.Kind == store.KindUpload {
		// a release's list holds until the next upload replaces it, however old it is
		inv, err := collect.ParseCycloneDX(s.Name, []byte(rep.Machine))
		if err != nil {
			return nil, nil, err
		}
		return []triage.Found{{From: s, Inventory: inv}}, inv.Gaps, nil
	}
	if age := r.Now().Sub(rep.At); age > cmpOr(r.Stale, 72*time.Hour) {
		return nil, nil, fmt.Errorf("%s's collector last reported on %s, which is too long ago to go by", s.Name, rep.At.Format("2 January at 15:04 MST"))
	}
	if rep.Kind == store.KindCluster {
		return inside(s, rep, nil, nil)
	}
	m, err := collect.ParseMachine(s.Name, rep.Machine)
	if err != nil {
		return nil, nil, err
	}
	m.Name = s.Name
	found := []triage.Found{{From: s, Inventory: m.Inventory, Machine: &m}}
	gaps := m.Gaps
	if rep.Containers != "" {
		// they're covered now, so the machine's gap about running containers doesn't apply
		gaps = slices.DeleteFunc(slices.Clone(gaps), func(g string) bool { return strings.Contains(g, "which aren't covered") })
		return inside(s, rep, found, gaps)
	}
	return found, gaps, nil
}

// inside adds the containers in a machine's report. For a cluster, that's everything it found.
func inside(s config.System, rep store.Report, found []triage.Found, gaps []string) ([]triage.Found, []string, error) {
	var cs Containers
	if err := json.Unmarshal([]byte(rep.Containers), &cs); err != nil {
		return nil, nil, fmt.Errorf("%s's containers: %w", s.Name, err)
	}
	for _, c := range cs.Containers {
		c.Name = s.Name + ": " + c.Name // as smm check names them
		if c.Image != "" {
			img, ok := cs.Images[c.Image]
			if !ok {
				c.Gaps = append(c.Gaps, "there's no package list for its image in the report")
			}
			c.Packages = slices.Concat(img.Packages, c.Packages)
		}
		f := triage.Found{From: s, Inventory: c}
		if text := cs.Kernels[strings.TrimPrefix(c.Name, s.Name+": ")]; text != "" {
			m, err := collect.ParseMachine(c.Name, text)
			if err != nil {
				f.Gaps = append(f.Gaps, "what its nodes' collectors read couldn't be used: "+err.Error())
			} else {
				f.Machine, f.Kernel = &m, m.Kernel
			}
		}
		found = append(found, f)
	}
	for _, g := range cs.Gaps {
		gaps = append(gaps, s.Name+": "+g)
	}
	return found, gaps, nil
}

// Setting asks the collector for one setting and waits for its answer.
func (r Reader) Setting(ctx context.Context, s config.System, what collect.Setting) (assess.Fact, error) {
	if rep, err := r.Store.LatestReport(ctx, s.Collector); err == nil && rep.Kind == store.KindUpload {
		return assess.Fact{}, fmt.Errorf("%s is an uploaded package list, so there's no machine to read %s's settings on", s.Name, what.Program)
	} else if err == nil && rep.Kind == store.KindCluster {
		return assess.Fact{}, fmt.Errorf("%s is a cluster and its collector doesn't look inside containers, so %s's settings weren't seen", s.Name, what.Program)
	}
	id, err := r.Store.Ask(ctx, s.Collector, what.Program+" "+what.Name, r.Now())
	if err != nil {
		return assess.Fact{}, err
	}
	wait := cmpOr(r.Wait, 10*time.Minute)
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(cmpOr(r.Poll, time.Second))
	defer tick.Stop()
	for {
		q, err := r.Store.Asked(ctx, id)
		switch {
		case err != nil && ctx.Err() == nil:
			return assess.Fact{}, err
		case err == nil && !q.Answered.IsZero() && q.Error != "":
			return assess.Fact{}, fmt.Errorf("%s's collector couldn't read %s's settings: %s", s.Name, what.Program, q.Error)
		case err == nil && !q.Answered.IsZero():
			var f assess.Fact
			if err := json.Unmarshal([]byte(q.Fact), &f); err != nil || f.Kind != "setting" {
				return assess.Fact{}, fmt.Errorf("%s's collector answered with something that isn't a setting", s.Name)
			}
			return f, nil
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return assess.Fact{}, fmt.Errorf("%s's collector didn't answer within %s, so %s's settings weren't seen. It's asked again once a day", s.Name, wait, what.Program)
			}
			return assess.Fact{}, ctx.Err()
		case <-tick.C:
		}
	}
}

func cmpOr(d, or time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return or
}
