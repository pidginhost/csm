package checks

import (
	"cmp"
	"strings"
)

func versionDigit(c byte) bool  { return c >= '0' && c <= '9' }
func versionLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

func versionNumber(v string) (string, string) {
	i := 0
	for i < len(v) && versionDigit(v[i]) {
		i++
	}
	return strings.TrimLeft(v[:i], "0"), v[i:]
}

func compareNumbers(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func versionEpoch(v string) (string, string) {
	if epoch, rest, ok := strings.Cut(v, ":"); ok {
		return strings.TrimLeft(epoch, "0"), rest
	}
	return "", v
}

// Keep epoch, version and release separate: 5.14.0.1-1 follows 5.14.0-99.
func compareRPMVersion(a, b string) int {
	ea, a := versionEpoch(a)
	eb, b := versionEpoch(b)
	if c := compareNumbers(ea, eb); c != 0 {
		return c
	}
	av, ar, _ := strings.Cut(a, "-")
	bv, br, _ := strings.Cut(b, "-")
	if c := rpmParts(av, bv); c != 0 {
		return c
	}
	return rpmParts(ar, br)
}

func rpmSegment(s string) (part, rest string, rank int) {
	for len(s) > 0 {
		switch {
		case s[0] == '~':
			return "", s[1:], -1
		case s[0] == '^':
			return "", s[1:], 1
		case versionDigit(s[0]):
			part, rest = versionNumber(s)
			return part, rest, 3
		case versionLetter(s[0]):
			i := 1
			for i < len(s) && versionLetter(s[i]) {
				i++
			}
			return s[:i], s[i:], 2
		default:
			s = s[1:]
		}
	}
	return "", "", 0
}

func rpmParts(a, b string) int {
	for {
		x, ar, k := rpmSegment(a)
		y, br, l := rpmSegment(b)
		if k != l || k == 0 {
			return cmp.Compare(k, l)
		}
		if x != y {
			if k == 3 {
				return compareNumbers(x, y)
			}
			return strings.Compare(x, y)
		}
		a, b = ar, br
	}
}

// Debian orders non-digits before each numeric run, with tilde before
// even the end of a string and punctuation after all letters.
func debOrder(s string) int {
	switch {
	case s == "" || versionDigit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case versionLetter(s[0]):
		return int(s[0])
	default:
		return int(s[0]) + 256
	}
}

func debParts(a, b string) int {
	for a != "" || b != "" {
		x, y := debOrder(a), debOrder(b)
		if x != y {
			return cmp.Compare(x, y)
		}
		if x != 0 {
			a, b = a[1:], b[1:]
			continue
		}
		an, ar := versionNumber(a)
		bn, br := versionNumber(b)
		if c := compareNumbers(an, bn); c != 0 {
			return c
		}
		a, b = ar, br
	}
	return 0
}

func compareDebVersion(a, b string) int {
	ea, a := versionEpoch(a)
	eb, b := versionEpoch(b)
	if c := compareNumbers(ea, eb); c != 0 {
		return c
	}
	split := func(v string) (string, string) {
		if i := strings.LastIndexByte(v, '-'); i >= 0 {
			return v[:i], v[i+1:]
		}
		return v, "0"
	}
	av, ar := split(a)
	bv, br := split(b)
	if c := debParts(av, bv); c != 0 {
		return c
	}
	return debParts(ar, br)
}
