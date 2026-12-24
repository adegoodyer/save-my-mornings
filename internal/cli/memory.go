package cli

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// heedMemoryLimit tells Go how much memory its container may use. Go doesn't look by itself, so it
// can leave memory it's done with for later and be killed for it. A tenth is left for what Go
// doesn't count. Somebody who set GOMEMLIMIT knows better. It gives what was set, 0 for nothing.
func heedMemoryLimit(root string) int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	// cgroup v2 and then v1, as the container sees them
	for _, f := range []string{"memory.max", "memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || n <= 0 || n >= 1<<50 { // "max" or how v1 says that there is none
			return 0
		}
		n -= n / 10
		debug.SetMemoryLimit(n)
		return n
	}
	return 0
}
