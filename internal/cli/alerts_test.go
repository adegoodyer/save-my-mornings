package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
	"github.com/adegoodyer/save-my-mornings/internal/config"
	"github.com/adegoodyer/save-my-mornings/internal/store"
)

func TestTheAlerterFollowsTheSettings(t *testing.T) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "webhook")
	must(t, os.WriteFile(hook, []byte("https://hooks.slack.example/services/T/B/x\n"), 0o600))
	t.Setenv("SMM_ALERTS_ON", "urgent")
	t.Setenv("SMM_ALERTS_QUIET_HOURS", "23:30-06:15")
	t.Setenv("SMM_ALERTS_WAKE_FOR", "none")
	t.Setenv("SMM_ALERTS_TIMEZONE", "Europe/London")
	p, err := config.Load(filepath.Join(dir, "none.yaml"), "")
	must(t, err)
	st, err := store.Open(dir)
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	app := &App{Version: "1.2.3", Now: func() time.Time { return noon }}
	a, err := alerter(p, st, hook, nil, app)
	must(t, err)
	if len(a.On) != 1 || a.On[0] != assess.Urgent || a.WakeUrgent || !a.Quiet || a.From != 23*60+30 || a.Until != 6*60+15 || a.Location.String() != "Europe/London" {
		t.Errorf("settings: %+v", a.Settings)
	}

	must(t, os.WriteFile(hook, []byte("hooks.slack.example/services/T/B/secretpart"), 0o600))
	if _, err := alerter(p, st, hook, nil, app); err == nil || strings.Contains(err.Error(), "secretpart") {
		t.Errorf("a webhook that isn't https: %v", err)
	}
}
