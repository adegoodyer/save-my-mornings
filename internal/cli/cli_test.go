package cli

import (
	"bytes"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = Run(t.Context(), &App{Out: &out, Err: &errs, Version: "1.2.3"}, args)
	return code, out.String(), errs.String()
}

func TestVersion(t *testing.T) {
	code, out, errs := run(t, "--version")
	if code != ExitOK || out != "smm 1.2.3\n" || errs != "" {
		t.Errorf("got %d, %q, %q", code, out, errs)
	}
}

func TestNoArgumentsShowsHelp(t *testing.T) {
	code, out, errs := run(t)
	if code != ExitOK || errs != "" {
		t.Errorf("got %d, stderr %q", code, errs)
	}
	for _, want := range []string{"Usage:", "In development"} {
		if !strings.Contains(out, want) {
			t.Errorf("help doesn't say %q:\n%s", want, out)
		}
	}
}

// A mistake is an error on stderr, never exit 1: that means "something needs action".
func TestMistakesExitTwo(t *testing.T) {
	for _, args := range [][]string{{"nonsense"}, {"--nonsense"}} {
		code, out, errs := run(t, args...)
		if code != ExitError || out != "" || !strings.HasPrefix(errs, "smm: ") || !strings.Contains(errs, "nonsense") {
			t.Errorf("%v: got %d, %q, %q", args, code, out, errs)
		}
	}
}
