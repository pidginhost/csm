package phpshield

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/atomicio"
)

// ExemptHomes resolves the exempt account names to their home directories,
// sorted and without duplicates. A name that does not resolve, or resolves
// to a home that could cover another account, is returned in unresolved.
func ExemptHomes(names []string, resolve func(string) (string, error)) (homes, unresolved []string) {
	for _, name := range names {
		home, err := resolve(name)
		if err != nil || !accountHomeShape(home) {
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
	return filepath.IsAbs(home) && filepath.Clean(home) == home && strings.Count(home, "/") >= 2
}

// ExemptScript reports whether script lies inside one of the exempt homes.
func ExemptScript(homes []string, script string) bool {
	if !filepath.IsAbs(script) || filepath.Clean(script) != script {
		return false
	}
	return slices.ContainsFunc(homes, func(home string) bool {
		return strings.HasPrefix(script, home+"/")
	})
}

// ReadExemptList returns the homes in the list at path. A missing or
// unreadable list exempts nobody, as it does for the Shield.
func ReadExemptList(path string) []string {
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
	// #nosec G301 -- every PHP pool must traverse it; nothing below is tenant-writable.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var data []byte
	for _, home := range homes {
		data = append(data, home+"\n"...)
	}
	return atomicio.AtomicWrite(path, 0o644, data)
}
