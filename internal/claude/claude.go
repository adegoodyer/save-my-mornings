// Package claude asks questions through the user's own Claude Code. It never sees the login.
package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Code runs the claude command with none of the user's own setup. It has no tools, unless
// it's told to search.
type Code struct {
	Command   string        // default "claude"
	ConfigDir string        // which login to use; empty for the usual one
	Model     string        // default "sonnet"
	Timeout   time.Duration // for each question; default 2 minutes
	Search    bool          // may search the web and nothing else
}

// Ask sends input and returns JSON that fits the schema.
func (c Code) Ask(ctx context.Context, system, schema, input string) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, or(c.Timeout, 2*time.Minute))
	defer cancel()
	dir, err := os.MkdirTemp("", "smm-") // empty, so there's nothing to read
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	tools := ""
	if c.Search {
		tools = "WebSearch"
	}
	cmd := exec.CommandContext(ctx, or(c.Command, "claude"), "-p",
		"--safe-mode", "--tools", tools, "--allowedTools", tools, "--strict-mcp-config", "--no-session-persistence",
		"--model", or(c.Model, "sonnet"),
		"--system-prompt", system, "--json-schema", schema, "--output-format", "json")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(input)
	if c.ConfigDir != "" {
		cmd.Env = append(os.Environ(), "CLAUDE_CONFIG_DIR="+c.ConfigDir)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("claude: %w", ctx.Err())
	}

	var out struct {
		IsError bool            `json:"is_error"`
		Result  string          `json:"result"`
		Answer  json.RawMessage `json:"structured_output"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		if runErr == nil {
			runErr = err
		}
		return nil, fmt.Errorf("claude: %w: %s", runErr, firstLine(stderr.String()))
	}
	switch {
	case out.IsError || runErr != nil:
		return nil, fmt.Errorf("claude: %s", firstLine(out.Result+"\n"+stderr.String()))
	case len(out.Answer) == 0 || string(out.Answer) == "null":
		return nil, errors.New("claude: no answer in the form asked for")
	}
	return out.Answer, nil
}

func or[T comparable](v, fallback T) T {
	var zero T
	if v == zero {
		return fallback
	}
	return v
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}
