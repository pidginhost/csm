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
// Relative paths, NULs and ".." cannot identify a directory lexically.
func siteRootComponents(path string) (parts []string, ok bool) {
	if !strings.HasPrefix(path, "/") || strings.IndexByte(path, 0) >= 0 {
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
		// A dangling link is a configured policy we failed to read.
		if _, statErr := os.Lstat(loginDefsPath); errors.Is(statErr, fs.ErrNotExist) {
			return defaultFirstRegularUID, nil
		}
	}
	if err != nil {
		return 0, fmt.Errorf("read UID policy: %w", err)
	}
	uidMin := uint32(defaultFirstRegularUID)
	for _, line := range bytes.Split(data, []byte("\n")) {
		line, _, _ = bytes.Cut(line, []byte("#"))
		fields := strings.Fields(string(line))
		if len(fields) == 0 {
			continue
		}
		if strings.HasPrefix(fields[0], "UID_MIN=") {
			return 0, fmt.Errorf("malformed UID_MIN in %s", loginDefsPath)
		}
		if fields[0] != "UID_MIN" {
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

// SiteOwner maps a site directory's owning UID to one of the accounts
// SiteAccounts listed. ok is false when no unique eligible account exists.
func SiteOwner(accounts []SiteAccount, uid uint32) (name string, ok bool) {
	for _, a := range accounts {
		if a.UID == uid {
			return a.Name, true
		}
	}
	return "", false
}

// SiteAccount is a local account eligible to own site content, with its
// registered home directory as recorded, unvalidated.
type SiteAccount struct {
	Name string
	UID  uint32
	Home string
}

// SiteAccounts lists, in record order, every regular local account. It
// leaves out one whose UID or name is ambiguous, root, one below UID_MIN, the
// overflow UID, an invalid name and web service users. An error means the
// account records or the UID policy could not be read, an attribution gap.
// There is no login-shell test: a nologin site user is still an owner.
func SiteAccounts() ([]SiteAccount, error) {
	uidMin, err := FirstRegularUID()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(passwdPath)
	if err != nil {
		return nil, fmt.Errorf("read local accounts: %w", err)
	}
	// Attribution travels by name after the UID lookup. Both directions
	// must be unique, even when the other record came first.
	var records []SiteAccount
	nameCount := make(map[string]int)
	uidCount := make(map[uint32]int)
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimLeft(line, " \t")
		// Comments and NIS inclusion/exclusion lines are not local users.
		if line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-' {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			return nil, fmt.Errorf("malformed local account record at line %d", n+1)
		}
		id, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("malformed local account UID at line %d", n+1)
		}
		if _, err := strconv.ParseUint(fields[3], 10, 32); err != nil {
			return nil, fmt.Errorf("malformed local account GID at line %d", n+1)
		}
		records = append(records, SiteAccount{Name: fields[0], UID: uint32(id), Home: fields[5]})
		nameCount[fields[0]]++
		uidCount[uint32(id)]++
	}
	var out []SiteAccount
	for _, a := range records {
		if nameCount[a.Name] != 1 || uidCount[a.UID] != 1 || a.UID == 0 || a.UID < uidMin || a.UID == overflowUID || !ValidAccountName(a.Name) {
			continue
		}
		switch a.Name {
		case "root", "nobody", "www-data", "apache", "nginx":
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

// SetPasswdPathForTest makes SiteAccounts read path and returns the undo.
// Exported so test packages other than platform can use the real policy.
func SetPasswdPathForTest(path string) (restore func()) {
	prev := passwdPath
	passwdPath = path
	return func() { passwdPath = prev }
}

// overflowUID is the owner the kernel reports for a file whose real owner has
// no mapping here, so an account with this UID proves nothing.
const overflowUID = 65534

// ValidAccountName reports whether name is a single account name, not a
// path. Callers join it under account roots, so slashes, dot-only names,
// spaces and control bytes are rejected.
func ValidAccountName(name string) bool {
	if strings.Trim(name, ".") == "" {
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
