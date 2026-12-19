package investigate

import (
	"strings"
)

// Compare puts two package versions in order the way their package manager does: below zero
// when a is older. Kind is deb, rpm or apk.
func Compare(kind, a, b string) int {
	switch kind {
	case "deb":
		return epochs(a, b, func(a, b string) int {
			av, ar := cutLast(a, "-")
			bv, br := cutLast(b, "-")
			if c := debPart(av, bv); c != 0 {
				return c
			}
			return debPart(ar, br)
		})
	case "rpm":
		return epochs(a, b, func(a, b string) int {
			av, ar := cutLast(a, "-")
			bv, br := cutLast(b, "-")
			if c := rpmPart(av, bv); c != 0 {
				return c
			}
			return rpmPart(ar, br)
		})
	default:
		return apk(a, b)
	}
}

func epochs(a, b string, rest func(a, b string) int) int {
	cut := func(s string) (string, string) {
		if e, r, ok := strings.Cut(s, ":"); ok {
			return e, r
		}
		return "0", s
	}
	ae, ar := cut(a)
	be, br := cut(b)
	if c := digits(ae, be); c != 0 {
		return c
	}
	return rest(ar, br)
}

func cutLast(s, sep string) (string, string) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// digits compares numbers of any length.
func digits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

func take(s string, want func(byte) bool) (string, string) {
	i := 0
	for i < len(s) && want(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// debPart is dpkg's order: ~ comes before everything, even the end, then letters, then the rest.
func debPart(a, b string) int {
	order := func(s string, i int) int {
		switch {
		case i >= len(s) || isDigit(s[i]):
			return 0
		case s[i] == '~':
			return -1
		case isAlpha(s[i]):
			return int(s[i])
		default:
			return int(s[i]) + 256
		}
	}
	for a != "" || b != "" {
		notDigit := func(c byte) bool { return !isDigit(c) }
		at, ar := take(a, notDigit)
		bt, br := take(b, notDigit)
		for i := range max(len(at), len(bt)) {
			if c := order(at, i) - order(bt, i); c != 0 {
				return c
			}
		}
		an, ar := take(ar, isDigit)
		bn, br := take(br, isDigit)
		if c := digits(an, bn); c != 0 {
			return c
		}
		a, b = ar, br
	}
	return 0
}

// rpmPart is rpmvercmp: runs of digits and letters, where digits are newer and ~ is older.
func rpmPart(a, b string) int {
	if a == b {
		return 0
	}
	other := func(c byte) bool { return !isDigit(c) && !isAlpha(c) && c != '~' && c != '^' }
	for a != "" || b != "" {
		_, a = take(a, other)
		_, b = take(b, other)
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if at || bt {
			if at != bt {
				if at {
					return -1
				}
				return 1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ac || bc {
			switch {
			case ac && bc:
				a, b = a[1:], b[1:]
				continue
			case ac && b == "", bc && a != "":
				return 1
			default:
				return -1
			}
		}
		if a == "" || b == "" {
			break
		}
		kind := isAlpha
		if isDigit(a[0]) {
			kind = isDigit
		}
		as, ar := take(a, kind)
		bs, br := take(b, kind)
		if bs == "" { // digits are newer than letters
			if isDigit(a[0]) {
				return 1
			}
			return -1
		}
		c := strings.Compare(as, bs)
		if isDigit(a[0]) {
			c = digits(as, bs)
		}
		if c != 0 {
			return c
		}
		a, b = ar, br
	}
	return len(a) - len(b)
}

// apk versions are 1.2.3b_rc1-r4.
func apk(a, b string) int {
	av, ar := cutLast(a, "-r")
	bv, br := cutLast(b, "-r")
	an, as, _ := strings.Cut(av, "_")
	bn, bs, _ := strings.Cut(bv, "_")
	ap, bp := strings.Split(an, "."), strings.Split(bn, ".")
	for i := range max(len(ap), len(bp)) {
		if i >= len(ap) {
			return -1
		}
		if i >= len(bp) {
			return 1
		}
		ad, al := take(ap[i], isDigit)
		bd, bl := take(bp[i], isDigit)
		if c := digits(ad, bd); c != 0 {
			return c
		}
		// 1 is older than 1a, which is older than 1.0
		next := func(letter string, more bool) int {
			switch {
			case letter != "":
				return 1
			case more:
				return 2
			}
			return 0
		}
		if c := next(al, i+1 < len(ap)) - next(bl, i+1 < len(bp)); c != 0 {
			return c
		}
		if c := strings.Compare(al, bl); c != 0 {
			return c
		}
	}
	if c := apkSuffix(as, bs); c != 0 {
		return c
	}
	return digits(ar, br)
}

func apkSuffix(a, b string) int {
	rank := func(s string) (int, string, string) {
		one, rest, _ := strings.Cut(s, "_")
		word, n := take(one, isAlpha)
		for i, w := range []string{"alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p"} {
			if w == word {
				return i, n, rest
			}
		}
		return 4, n, rest
	}
	for a != "" || b != "" {
		ar, an, rest := rank(a)
		br, bn, restB := rank(b)
		if ar != br {
			return ar - br
		}
		if c := digits(an, bn); c != 0 {
			return c
		}
		a, b = rest, restB
	}
	return 0
}
