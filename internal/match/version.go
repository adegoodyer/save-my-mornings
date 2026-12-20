package match

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adegoodyer/save-my-mornings/internal/cve"
)

var (
	number     = regexp.MustCompile(`^\d+(?:\.\d+)*`)
	before     = regexp.MustCompile(`^[-._~]?(alpha|beta|rc|pre|dev|snapshot|b\d|a\d)`) // 2.0.0-rc1 comes before 2.0.0
	prerelease = regexp.MustCompile(`[-._~]?(alpha|beta|rc|pre|dev|snapshot)[-.]?\d*$`)
	commit     = regexp.MustCompile(`-(0\.)?\d{14}-[0-9a-f]{12}`)  // Go's v0.0.0-20220411220226-7b82a4e95df4: the number says nothing
	less       = regexp.MustCompile(`(^|[\s,])<\s*v?(\d[\w.+-]*)`) // GitHub writes ranges as ">= 4.0.0, < 6.4.6"
)

// PastEveryFix reports whether a version is at or after every fix in a list of affected
// versions. Only then is it safe to drop: a version below one fix may have another, or
// none. A version that isn't listed says nothing.
//
// One of the fixes has to start with the same number. OpenLDAP 2.6.10 isn't past a fix in
// 0.9.34: that's the version of LMDB, which comes with it.
func PastEveryFix(version string, affected []cve.Version) bool {
	past, alike := pastFixes(version, affected)
	return past && alike
}

// pastFixes is the same without that last rule. It says whether one did start with the same
// number.
func pastFixes(version string, affected []cve.Version) (past, alike bool) {
	have, ok := numbers(version)
	if !ok || commit.MatchString(version) {
		return false, false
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
				return false, false // "all versions" or the last one known to be affected: no fix named
			}
			fix = m[2]
		}
		// a release is past its own betas, so a fix in 3.0.0-beta4 is in 3.0.0
		n, ok := numbers(prerelease.ReplaceAllString(strings.ToLower(fix), ""))
		if !ok || commit.MatchString(fix) || strings.Contains(fix, "*") || compare(have, n) < 0 {
			return false, false
		}
		if len(n) <= 2 && len(have) > len(n) && slices.Equal(have[:len(n)], n) {
			return false, false // Vim's records say "before 8.2" for a fix in 8.2.3923, so 8.2.2637 isn't past it
		}
		fixes++
		alike = alike || have[0] == n[0]
	}
	return fixes > 0, alike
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
