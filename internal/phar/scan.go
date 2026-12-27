package phar

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MemberName recovers the name from the quoted wire label.
func (p Part) MemberName() string {
	quoted, ok := strings.CutPrefix(p.Label, "member ")
	if !ok || len(quoted) > 4*maxLabel+2 {
		return ""
	}
	name, err := strconv.Unquote(quoted)
	if err != nil || len(name) > maxLabel || memberLabel([]byte(name)) != p.Label {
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

// Scan judges each part alone and reports a rule once, with the first part it
// matched. With whole set it judges data as one piece too, and so it does when
// the deadline leaves parts out. Key tells rules apart, as YAML permits
// duplicate names, and scan gets the extension of a member's name.
func Scan[T any, K comparable](data []byte, parts []Part, whole bool, deadline time.Time,
	scan func([]byte, string) ([]T, error), key func(T) K, label func(*T, string),
) ([]T, error) {
	var out []T
	seen := map[K]bool{}
	add := func(content []byte, ext, part string) error {
		found, err := scan(content, ext)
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
		if time.Now().After(deadline) {
			whole = true
			break
		}
		if err := add(p.Content(data), filepath.Ext(p.MemberName()), p.Label); err != nil {
			return nil, err
		}
	}
	if whole {
		if err := add(data, "", ""); err != nil {
			return nil, err
		}
	}
	return out, nil
}
