package phar

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MemberName recovers the name from the quoted wire label.
func (p Part) MemberName() string {
	quoted, ok := strings.CutPrefix(p.Label, "member ")
	quoted, trimmed := strings.CutPrefix(quoted, "...")
	if !ok || len(quoted) > 4*maxLabel+2 {
		return ""
	}
	name, err := strconv.Unquote(quoted)
	if err != nil || len(name) > maxLabel || trimmed && len(name) != maxLabel || strconv.QuoteToASCII(name) != quoted {
		return ""
	}
	return name
}

// ValidLabel accepts only the part names that Split can produce.
func ValidLabel(label string) bool {
	switch label {
	case "stub", "file list", "signature":
		return true
	}
	return (Part{Label: label}).MemberName() != ""
}

// scanBudget is the time for the parts of data. It follows what they hold, not
// the size of the archive: padding packs to almost nothing, and would take the
// time from the packed members after it. A realtime snapshot stays below 10 s.
func scanBudget(data []byte, parts []Part) time.Duration {
	size := 0
	for _, p := range parts {
		size += len(p.Content(data))
	}
	return 2*time.Second + time.Duration(size)*10*time.Microsecond
}

// Scan judges each part alone and reports a rule once, with the first part it
// matched. With whole set it judges data as one piece too, and so it does when
// the time for the parts runs out, at latest if that is set. Key tells rules
// apart, as YAML permits duplicate names, and scan gets the extension of a
// member's name.
// Only part scans get a deadline. An interrupted part requires a whole scan.
func Scan[T any, K comparable](data []byte, parts []Part, whole bool, latest time.Time,
	scan func([]byte, string, time.Time) ([]T, error), key func(T) K, label func(*T, string),
) ([]T, error) {
	deadline := time.Now().Add(scanBudget(data, parts))
	if !latest.IsZero() && latest.Before(deadline) {
		deadline = latest
	}
	var out []T
	seen := map[K]bool{}
	add := func(content []byte, ext, part string, until time.Time) error {
		found, err := scan(content, ext, until)
		for _, m := range found {
			if k := key(m); !seen[k] {
				seen[k] = true
				label(&m, part)
				out = append(out, m)
			}
		}
		return err
	}
	for _, p := range parts {
		if !time.Now().Before(deadline) {
			whole = true
			break
		}
		if err := add(p.Content(data), filepath.Ext(p.MemberName()), p.Label, deadline); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				whole = true
				break
			}
			return nil, err
		}
	}
	if whole || !time.Now().Before(deadline) {
		if err := add(data, "", "", time.Time{}); err != nil {
			return nil, err
		}
	}
	return out, nil
}
