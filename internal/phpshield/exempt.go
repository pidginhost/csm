package phpshield

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/atomicio"
)

var accountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)

// ValidAccountName reports whether name can identify a hosting account.
func ValidAccountName(name string) bool { return accountName.MatchString(name) }

// ExemptHomes resolves the exempt account names to their home directories,
// sorted and without duplicates. A name that does not resolve, or resolves
// to a home that could cover another account, is returned in unresolved.
func ExemptHomes(names []string, resolve func(string) (string, error)) (homes, unresolved []string) {
	for _, name := range names {
		home, err := resolve(name)
		if err != nil || !ValidAccountName(name) || !accountHomeShape(home) {
			if !slices.Contains(unresolved, name) {
				unresolved = append(unresolved, name)
			}
			continue
		}
		if !slices.Contains(homes, home) {
			homes = append(homes, home)
		}
	}
	slices.Sort(homes)
	return homes, unresolved
}

// accountHomeShape refuses "/", account roots such as /home and anything
// relative or uncleaned: the Shield matches by prefix, so such an entry
// would exempt every account below it.
func accountHomeShape(home string) bool {
	return filepath.IsAbs(home) && !strings.ContainsAny(home, "\x00\r\n") && filepath.Clean(home) == home && strings.Count(home, "/") >= 2
}

// ExemptHome returns the listed home containing the reported script path.
func ExemptHome(homes []string, script string) string {
	if !filepath.IsAbs(script) || filepath.Clean(script) != script {
		return ""
	}
	for _, home := range homes {
		if strings.HasPrefix(script, home+"/") {
			return home
		}
	}
	return ""
}

// The installation directory is operator-controlled. Inside it, trust only
// real files and directories that an unprivileged PHP pool cannot replace.
func protectedListPath(path string, kind os.FileMode, owner int) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int64(stat.Uid) != int64(owner) || info.Mode().Type() != kind || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("unsafe PHP Shield exemption path %s", path)
	}
	return info, nil
}

// ReadExemptList returns the homes in the list at path. A missing or
// unreadable list exempts nobody, as it does for the Shield.
func ReadExemptList(path string, owner int) []string {
	if _, err := protectedListPath(filepath.Dir(path), os.ModeDir, owner); err != nil {
		return nil
	}
	if _, err := protectedListPath(path, 0, owner); err != nil {
		return nil
	}
	// #nosec G304 -- fixed root-owned list path.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var homes []string
	for _, line := range strings.Split(string(data), "\n") {
		if accountHomeShape(line) {
			homes = append(homes, line)
		}
	}
	return homes
}

// WriteExemptList replaces the list the Shield reads, one home per line.
func WriteExemptList(path string, homes []string) error {
	if err := EnsureExemptDir(filepath.Dir(path)); err != nil {
		return err
	}
	var data []byte
	for _, home := range homes {
		data = append(data, home+"\n"...)
	}
	return atomicio.AtomicWrite(path, 0o644, data)
}

// EnsureExemptDir provisions the directory shared by the confined daemon and PHP pools.
func EnsureExemptDir(dir string) error {
	// #nosec G301 -- every PHP pool must traverse it; nothing below is tenant-writable.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	info, err := protectedListPath(dir, os.ModeDir, os.Geteuid())
	if err != nil {
		return err
	}
	// A restrictive installer umask must not hide the list from PHP.
	if info.Mode().Perm()&0111 != 0111 {
		// #nosec G302 -- PHP pools need search permission on the operator-owned directory.
		if err := os.Chmod(dir, info.Mode().Perm()|0111); err != nil {
			return err
		}
	}
	return nil
}
