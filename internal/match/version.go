package match

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

var (
	number = regexp.MustCompile(`^\d+(?:\.\d+)*`)
	before = regexp.MustCompile(`^[-._~]?(alpha|beta|rc|pre|dev|snapshot|b\d|a\d)`) // 2.0.0-rc1 comes before 2.0.0
	less   = regexp.MustCompile(`(^|[\s,])<\s*v?(\d[\w.+-]*)`)                      // GitHub writes ranges as ">= 4.0.0, < 6.4.6"
)

// PastEveryFix reports whether a version is at or after every fix in a list of affected
// versions. Only then is it safe to drop: a version below one fix may have another, or
// none. A version that isn't listed says nothing.
func PastEveryFix(version string, affected []cve.Version) bool {
	have, ok := numbers(version)
	if !ok {
		return false
	}
	fixes := 0
	for _, v := range affected {
		fix := ""
		switch {
		case v.Status != "affected":
			continue // the fixes are in the affected ranges too
		case v.VersionType == "git":
			continue // commits, beside a range of versions
		case v.LessThan != "":
			fix = v.LessThan
		default:
			m := less.FindStringSubmatch(v.Version)
			if m == nil {
				return false // "all versions", or the last one known to be affected: no fix named
			}
			fix = m[2]
		}
		n, ok := numbers(fix)
		if !ok || strings.Contains(fix, "*") || compare(have, n) < 0 {
			return false
		}
		fixes++
	}
	return fixes > 0
}

// numbers gives the upstream part of a version: 1:3.0.13-0ubuntu3.6 is 3.0.13.
func numbers(version string) ([]int, bool) {
	v := strings.TrimSpace(version)
	if epoch, rest, ok := strings.Cut(v, ":"); ok && strings.Trim(epoch, "0123456789") == "" {
		v = rest
	}
	v = strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	m := number.FindString(v)
	if m == "" {
		return nil, false
	}
	if before.MatchString(strings.ToLower(v[len(m):])) {
		return nil, false
	}
	var out []int
	for p := range strings.SplitSeq(m, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func compare(a, b []int) int {
	for i := range max(len(a), len(b)) {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x - y
		}
	}
	return 0
}
