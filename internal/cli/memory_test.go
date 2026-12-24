package cli

import (
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestHeedMemoryLimit(t *testing.T) {
	t.Cleanup(func() { debug.SetMemoryLimit(math.MaxInt64) })
	for _, tt := range []struct {
		name, file, says, env string
		want                  int64
	}{
		{"a container", "memory.max", "1000000000\n", "", 900000000},
		{"an older one", "memory/memory.limit_in_bytes", "1000000000\n", "", 900000000},
		{"no limit", "memory.max", "max\n", "", 0},
		{"no limit on an older one", "memory/memory.limit_in_bytes", "9223372036854771712\n", "", 0},
		{"no container", "other", "", "", 0},
		{"somebody set it", "memory.max", "1000000000\n", "300MiB", 0},
	} {
		debug.SetMemoryLimit(math.MaxInt64)
		root := t.TempDir()
		f := filepath.Join(root, tt.file)
		must(t, os.MkdirAll(filepath.Dir(f), 0o700))
		must(t, os.WriteFile(f, []byte(tt.says), 0o600))
		t.Setenv("GOMEMLIMIT", tt.env)
		got := heedMemoryLimit(root)
		now := debug.SetMemoryLimit(-1) // a negative one only reads it
		if got != tt.want || tt.want > 0 && now != tt.want || tt.want == 0 && now != math.MaxInt64 {
			t.Errorf("%s: %d and Go has %d, want %d", tt.name, got, now, tt.want)
		}
	}
}
