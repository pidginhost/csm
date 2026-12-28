package phpshield

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var pinDirName = regexp.MustCompile(`^/[A-Za-z0-9._-]+$`)

// ValidPinDir limits generated PHP and Apache directives to a top-level
// directory with no wildcards, path aliases or quoting characters.
func ValidPinDir(dir string) bool {
	return pinDirName.MatchString(dir) && filepath.Clean(dir) == dir
}

// IniContent returns the ini file that loads the Shield. For scripts below a
// pinned directory, PHP refuses any later change to the setting: .user.ini,
// .htaccess, PHP_VALUE and PHP_ADMIN_VALUE. This holds for PHP-FPM, CGI and
// LiteSpeed PHP. Apache's own PHP module ignores these sections.
func IniContent(script string, pinned []string) string {
	setting := "auto_prepend_file = " + script + "\n"
	var b strings.Builder
	b.WriteString("; CSM PHP Shield - runtime protection\n" + setting)
	if len(pinned) > 0 {
		b.WriteString("; Accounts cannot override a setting in these sections.\n")
	}
	for _, dir := range pinned {
		b.WriteString("[PATH=" + dir + "]\n" + setting)
	}
	return b.String()
}

// PinnedDirs returns the directories data, an ini file written by IniContent,
// pins script for.
func PinnedDirs(data []byte, script string) []string {
	// Disagreement in one section does not invalidate the other pins.
	readings := prependReadings(data)
	current := effectivePins(readings[0], script)
	old := effectivePins(readings[1], script)
	var dirs []string
	for dir, pinned := range current {
		if pinned && old[dir] {
			dirs = append(dirs, dir)
		}
	}
	slices.Sort(dirs)
	return dirs
}

func effectivePins(settings []INISetting, script string) map[string]bool {
	effective := make(map[string]bool)
	for _, setting := range settings {
		section, ok := strings.CutPrefix(setting.section, "[PATH=")
		if !ok {
			continue
		}
		dir, ok := strings.CutSuffix(section, "]")
		if !ok || !ValidPinDir(dir) {
			continue
		}
		if setting.ExactKey {
			effective[dir] = setting.Value == script
		}
	}
	return effective
}

// PinDirs returns the first-level directory of each path and of the place it
// resolves to: a web server may pass PHP either form. PHP never applies a
// section for "/" itself.
func PinDirs(paths []string, resolve func(string) (string, error)) []string {
	var dirs []string
	add := func(path string) {
		if !filepath.IsAbs(path) {
			return
		}
		first, _, _ := strings.Cut(filepath.Clean(path)[1:], "/")
		if dir := "/" + first; ValidPinDir(dir) && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	for _, path := range paths {
		add(path)
		if resolved, err := resolve(path); err == nil {
			add(resolved)
		}
	}
	slices.Sort(dirs)
	return dirs
}
