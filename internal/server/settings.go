package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/store"
	"github.com/adegoodyer/save-my-mornings/internal/triage"
)

// ToldFor is how long an answer that somebody gave counts. Nothing here can see it change, as it may be
// in a Secret, so an old one could keep saying that something risky is off.
const ToldFor = 7 * 24 * time.Hour

// SettingsRead is the state that says when settings were last looked at. Emptying it has the next run do so.
const SettingsRead = "settings.read"

// ToldSetting is what smm explain sends after reading a setting with somebody's own access.
type ToldSetting struct {
	System  string `json:"system"`  // such as "shop: default/web, container nginx"
	Setting string `json:"setting"` // such as "nginx listen"
	Image   string `json:"image"`   // what it runs where the setting was read
	Fact    string `json:"fact"`
}

func (s *Server) tell(w http.ResponseWriter, r *http.Request) {
	var in ToldSetting
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send a system, a setting, its image and what was found"})
		return
	}
	if err := s.keep(r.Context(), in); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	reply(w, http.StatusOK, map[string]any{"ok": true, "until": s.Now().Add(ToldFor)})
}

func (s *Server) keep(ctx context.Context, in ToldSetting) error {
	what, err := collect.ParseSetting(in.Setting)
	if err != nil {
		return err
	}
	fact := strings.TrimSpace(in.Fact)
	if fact == "" || len(fact) > 8<<10 {
		return errors.New("what was found is missing or too long")
	}
	name, container, ok := collect.ContainerIn(in.System)
	if !ok {
		return fmt.Errorf("%s isn't a container in a cluster", in.System)
	}
	rep, err := s.Store.LatestReport(ctx, name)
	if err != nil || rep.Kind != store.KindCluster {
		return fmt.Errorf("no cluster called %s reports to this server", name)
	}
	var cs Containers
	if err := json.Unmarshal([]byte(rep.Containers), &cs); err != nil {
		return fmt.Errorf("%s's report couldn't be read: %w", name, err)
	}
	for _, c := range cs.Containers {
		if c.Name != container {
			continue
		}
		// the same name could be in another cluster too, such as a test one
		if have := collect.ImageOf(c.Context); have != in.Image {
			return fmt.Errorf("%s runs %s there, but %s where the setting was read. It may be another cluster or have changed since the last report", in.System, have, in.Image)
		}
		if err := s.Store.Tell(ctx, store.Told{System: in.System, Setting: what.Program + " " + what.Name, Fact: collect.Redact(fact), Runs: runs(c), At: s.Now()}); err != nil {
			return err
		}
		return s.Store.SetState(ctx, SettingsRead, "")
	}
	return fmt.Errorf("%s isn't in %s's latest report", container, name)
}

// runs changes when a container gets another image.
func runs(c collect.Inventory) string { return c.Image + " " + collect.ImageOf(c.Context) }

// Told gives an engine what somebody said about a container's setting, while it still counts.
func (r Reader) Told(ctx context.Context, f triage.Found, what collect.Setting) (assess.Fact, bool) {
	t, ok, err := r.Store.Told(ctx, f.Name, what.Program+" "+what.Name, r.Now().Add(-ToldFor))
	if err != nil || !ok || t.Runs != runs(f.Inventory) {
		return assess.Fact{}, false
	}
	return assess.Fact{Kind: "setting", Text: t.Fact}, true
}

// EndTold forgets the answers that have become too old. The verdicts that rest on them are then judged
// again in the same run.
func (r Reader) EndTold(ctx context.Context) error {
	n, err := r.Store.ForgetTold(ctx, r.Now().Add(-ToldFor))
	if err != nil || n == 0 {
		return err
	}
	return r.Store.SetState(ctx, SettingsRead, "")
}
