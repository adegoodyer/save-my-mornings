package investigate

import (
	"fmt"
	"math/rand/v2"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func TestCompare(t *testing.T) {
	for _, tt := range []struct {
		kind, older, newer string
	}{
		{"deb", "8.2.32-1~deb12u1", "8.2.35-1~deb12u1"},
		{"deb", "7.3.33-34+debsuryorg12.1+1", "7.3.33-35"},
		{"deb", "1:9.6p1-3ubuntu13.9", "1:9.6p1-3ubuntu13.20"},
		{"deb", "9.9", "1:0.1"},
		{"deb", "2.0~rc1-1", "2.0-1"},
		{"deb", "1.0-1", "1.0-1+b1"},
		{"deb", "1.0-1~bpo12+1", "1.0-1"},
		{"rpm", "0:8.3.19-1.el10_0.1", "8.3.19-1.el10_0.2"},
		{"rpm", "8.7p1-9.el9", "8.7p1-45.el9"},
		{"rpm", "1.0~rc1-1", "1.0-1"},
		{"rpm", "1.0-1", "1.0^git1-1"},
		{"rpm", "3.0.7", "1:3.0.7"},
		{"rpm", "1.0a", "1.0.1"},
		{"apk", "10.0_p1-r9", "10.0_p1-r11"},
		{"apk", "1.22.3-r0", "1.22.4-r0"},
		{"apk", "1.2.0_rc1-r0", "1.2.0-r0"},
		{"apk", "1.2.0-r0", "1.2.0_p1-r0"},
		{"apk", "1.2-r5", "1.2.1-r0"},
		{"apk", "1.2a-r0", "1.2b-r0"},
		{"apk", "1.2-r0", "1.2a-r0"},
		{"apk", "2b-r0", "2.1.2-r0"},
		{"apk", "10a-r0", "10.1.1a-r0"},
	} {
		if Compare(tt.kind, tt.older, tt.newer) >= 0 || Compare(tt.kind, tt.newer, tt.older) <= 0 {
			t.Errorf("%s: %s should be older than %s", tt.kind, tt.older, tt.newer)
		}
		if Compare(tt.kind, tt.newer, tt.newer) != 0 {
			t.Errorf("%s: %s isn't the same as itself", tt.kind, tt.newer)
		}
	}
}

// A wrong order here is a false all-clear, so it's compared with dpkg itself.
func TestCompareAgreesWithDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("needs dpkg")
	}
	r := rand.New(rand.NewPCG(1, 2))
	version := func() string {
		var b strings.Builder
		if r.IntN(4) == 0 {
			fmt.Fprintf(&b, "%d:", r.IntN(3))
		}
		fmt.Fprintf(&b, "%d", r.IntN(12))
		for range r.IntN(6) {
			b.WriteString([]string{".", "+", "~", "a", "rc", "0", "9", "10", "dfsg", "p1"}[r.IntN(10)])
		}
		fmt.Fprintf(&b, "-%d", r.IntN(12))
		for range r.IntN(4) {
			b.WriteString([]string{".", "+", "~", "ubuntu", "deb12u", "1", "20"}[r.IntN(7)])
		}
		return b.String()
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for range 300 {
		a, b := version(), version()
		if r.IntN(3) == 0 {
			b = a + []string{"~", "+", "1", ".1"}[r.IntN(4)]
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			want := 0
			if exec.Command("dpkg", "--compare-versions", a, "lt", b).Run() == nil {
				want = -1
			} else if exec.Command("dpkg", "--compare-versions", a, "gt", b).Run() == nil {
				want = 1
			}
			if got := sign(Compare("deb", a, b)); got != want {
				t.Errorf("%s and %s: got %d, dpkg says %d", a, b, got, want)
			}
		})
	}
	wg.Wait()
}
