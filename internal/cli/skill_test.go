package cli

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The skill tells somebody's assistant which commands to run, so every one has to exist with
// the flags that it names.
func TestTheSkillNamesRealCommands(t *testing.T) {
	b, err := os.ReadFile("../../plugin/skills/ask/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, m := range regexp.MustCompile("(?:`|Bash\\()smm ([a-z]+)([^`)\n]*)[`)]").FindAllStringSubmatch(string(b), -1) {
		m[2] = regexp.MustCompile(`<[^>]*>|\[[^]]*\]|\*`).ReplaceAllString(m[2], "")
		root := newRoot(&App{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
		words := []string{m[1]}
		for _, w := range strings.Fields(m[2]) {
			if regexp.MustCompile("^[a-z]+$").MatchString(w) {
				words = append(words, w)
			}
		}
		cmd, rest, err := root.Find(words)
		if err != nil || cmd == root || len(rest) > 0 {
			t.Errorf("there's no %q", "smm "+m[1]+m[2])
			continue
		}
		found[cmd.Name()] = true
		for _, f := range regexp.MustCompile(`--([a-z]+)`).FindAllStringSubmatch(m[2], -1) {
			if cmd.Flags().Lookup(f[1]) == nil {
				t.Errorf("smm %s has no --%s", m[1], f[1])
			}
		}
	}
	for _, c := range []string{"status", "history", "explain", "check", "mute"} {
		if !found[c] {
			t.Errorf("it says nothing about smm %s that this test can read", c)
		}
	}
	// what it may run without asking only reads what's there already
	_, allowed, _ := strings.Cut(string(b), "allowed-tools:")
	allowed, _, _ = strings.Cut(allowed, "\n")
	for _, m := range regexp.MustCompile(`Bash\(([^)]*)\)`).FindAllStringSubmatch(allowed, -1) {
		if w := strings.Fields(m[1]); len(w) < 2 || w[0] != "smm" || w[1] != "status" && w[1] != "history" {
			t.Errorf("it may run %q without asking", m[1])
		}
	}
}
