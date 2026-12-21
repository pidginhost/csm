package platform

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// Local account sources for site attribution; tests point them at fixtures.
var (
	loginDefsPath = "/etc/login.defs"
	passwdPath    = "/etc/passwd"
)

// defaultFirstRegularUID is shadow-utils' UID_MIN when login.defs omits it.
const defaultFirstRegularUID = 1000

// siteRootComponents splits an absolute path into its nonempty components.
// ok is false for a relative path or one with "..": a lexical answer for
// those could differ from the directory the kernel reaches.
func siteRootComponents(path string) (parts []string, ok bool) {
	if !strings.HasPrefix(path, "/") {
		return nil, false
	}
	for _, c := range strings.Split(path, "/") {
		switch c {
		case "", ".":
		case "..":
			return nil, false
		default:
			parts = append(parts, c)
		}
	}
	return parts, true
}

// InForbiddenSiteTree reports whether path is inside a tree that site
// discovery never enters: /etc, /proc, /sys, /dev, /boot or /run. It
// compares whole components and applies no minimum depth, so a caller can
// test each directory before descending into it. Relative paths and paths
// with ".." count as forbidden.
func InForbiddenSiteTree(path string) bool {
	parts, ok := siteRootComponents(path)
	if !ok {
		return true
	}
	if len(parts) == 0 {
		return false
	}
	switch parts[0] {
	case "etc", "proc", "sys", "dev", "boot", "run":
		return true
	}
	return false
}

// RefusedSiteRoot reports whether path may not be a site root or grant: /,
// any top-level directory, the forbidden trees, and /usr paths with fewer
// than three components counting usr. Check both the declared path and the
// resolved target.
func RefusedSiteRoot(path string) bool {
	if InForbiddenSiteTree(path) {
		return true
	}
	parts, _ := siteRootComponents(path)
	return len(parts) < 2 || parts[0] == "usr" && len(parts) < 3
}

// FirstRegularUID returns the active UID_MIN from login.defs, or 1000 when
// the file or the setting is absent. A file that cannot be read or holds a
// malformed value is an error, never the default.
func FirstRegularUID() (uint32, error) {
	data, err := os.ReadFile(loginDefsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultFirstRegularUID, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read UID policy: %w", err)
	}
	uidMin := uint32(defaultFirstRegularUID)
	for _, line := range bytes.Split(data, []byte("\n")) {
		line, _, _ = bytes.Cut(line, []byte("#"))
		fields := strings.Fields(string(line))
		if len(fields) == 0 || fields[0] != "UID_MIN" {
			continue
		}
		if len(fields) != 2 {
			return 0, fmt.Errorf("malformed UID_MIN in %s", loginDefsPath)
		}
		n, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("malformed UID_MIN in %s: %w", loginDefsPath, err)
		}
		// Later settings override earlier ones, as in shadow-utils.
		uidMin = uint32(n)
	}
	return uidMin, nil
}

// SiteOwner maps a site directory's owning UID to a regular local account.
// ok is false with a nil error when no unique eligible account exists: the
// UID is unknown, shared by several names, root, below UID_MIN, held by an
// invalid name or by a web service user. A non-nil error means the account
// records or the UID policy could not be read, an attribution gap. There is
// no login-shell test: a nologin site user is still an owner.
func SiteOwner(uid uint32) (name string, ok bool, err error) {
	uidMin, err := FirstRegularUID()
	if err != nil {
		return "", false, err
	}
	data, err := os.ReadFile(passwdPath)
	if err != nil {
		return "", false, fmt.Errorf("read local accounts: %w", err)
	}
	var names []string
	for n, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			return "", false, fmt.Errorf("malformed local account record at line %d", n+1)
		}
		id, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return "", false, fmt.Errorf("malformed local account UID at line %d", n+1)
		}
		if uint32(id) == uid {
			names = append(names, fields[0])
		}
	}
	if len(names) != 1 || uid == 0 || uid < uidMin || !ValidAccountName(names[0]) {
		return "", false, nil
	}
	switch names[0] {
	case "nobody", "www-data", "apache", "nginx":
		return "", false, nil
	}
	return names[0], true, nil
}

// ValidAccountName reports whether name is a single account name, not a
// path. Callers join it under account roots, so slashes, dot-only names,
// spaces and control bytes are rejected.
func ValidAccountName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b >= 'a' && b <= 'z' ||
			b >= 'A' && b <= 'Z' ||
			b >= '0' && b <= '9' ||
			b == '_' || b == '-' || b == '.' {
			continue
		}
		return false
	}
	return true
}
