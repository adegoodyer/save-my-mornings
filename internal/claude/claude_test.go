package claude

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fake puts a script in place of the claude command.
func fake(t *testing.T, script string) Code {
	t.Helper()
	path := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return Code{Command: path}
}

func TestAskRunsWithNothingToReach(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	c := fake(t, `{ printf '%s|' "$@"; echo; ls -A | wc -l; echo "$CLAUDE_CONFIG_DIR"; cat; } > `+log+`
echo '{"is_error":false,"structured_output":{"ok":true}}'`)
	c.ConfigDir = "/work"
	got, err := c.Ask(t.Context(), "rules", "{}", "evidence")
	if err != nil || string(got) != `{"ok":true}` {
		t.Fatalf("got %s, %v", got, err)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for _, want := range []string{"|--tools||", "|--safe-mode|", "|--strict-mcp-config|", "|--no-session-persistence|", "|--system-prompt|rules|"} {
		if !strings.Contains("|"+lines[0], want) {
			t.Errorf("not run with %q: %s", want, lines[0])
		}
	}
	if strings.Contains(string(b), "WebSearch") {
		t.Error("it could search the web without being told to")
	}
	if strings.TrimSpace(lines[1]) != "0" {
		t.Errorf("the folder it ran in has %s files", lines[1])
	}
	if lines[2] != "/work" || lines[3] != "evidence" {
		t.Errorf("login %q, input %q", lines[2], lines[3])
	}
}

func TestSearchIsTheOnlyTool(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	c := fake(t, `printf '%s|' "$@" > `+log+`; echo '{"structured_output":{}}'`)
	c.Search = true
	if _, err := c.Ask(t.Context(), "", "{}", ""); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(b), "|--tools|WebSearch|--allowedTools|WebSearch|--strict-mcp-config|") {
		t.Errorf("run with %s, %v", b, err)
	}
}

func TestAskFailures(t *testing.T) {
	for _, tt := range []struct{ name, script, want string }{
		{"usage limit", `echo '{"is_error":true,"result":"You have hit your limit"}'; exit 1`, "hit your limit"},
		{"no answer", `echo '{"is_error":false,"result":"sorry"}'`, "no answer"},
		{"a null answer", `echo '{"is_error":false,"structured_output":null}'`, "no answer"},
		{"not JSON", `echo oops >&2; exit 1`, "oops"},
	} {
		if _, err := fake(t, tt.script).Ask(t.Context(), "", "{}", ""); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestAskGivesUp(t *testing.T) {
	c := fake(t, "exec sleep 5")
	c.Timeout = 50 * time.Millisecond
	if _, err := c.Ask(t.Context(), "", "{}", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}
