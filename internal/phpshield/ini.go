package phpshield

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/platform"
)

// IniName is the scan-directory ini file that loads the Shield.
const IniName = "zzz_csm_shield.ini"

// IniDirGlobs are the PHP ini scan directories the Shield is installed into.
var IniDirGlobs = []string{
	"/opt/cpanel/ea-php*/root/etc/php.d",
	"/opt/alt/php*/etc/php.d",
	"/usr/local/lsws/lsphp*/etc/php.d",
	// Debian and Ubuntu give each SAPI its own directory. Leave out the CLI's.
	"/etc/php/*/fpm/conf.d",
	"/etc/php/*/apache2/conf.d",
	"/etc/php/*/cgi/conf.d",
	"/etc/php/*/litespeed/conf.d",
	// The RHEL family and Remi share one directory between all SAPIs.
	rhelIniDir,
	"/etc/opt/remi/php*/php.d",
}

// ManualIniDirGlobs are scan directories an operator sets the Shield up in by
// hand. CSM reads them to tell whether every PHP loads it, and never writes or
// removes a setting there: the panel owns them.
var ManualIniDirGlobs = []string{
	"/opt/plesk/php/*/etc/php.d",
	"/usr/local/php[0-9]*/lib/php.conf.d", // DirectAdmin
}

var (
	rhelIniDir     = "/etc/php.d"
	debianIniDir   = regexp.MustCompile(`^(.*)/etc/php/([^/]+)/(fpm|apache2|cgi|litespeed)/conf\.d$`)
	remiIniDir     = regexp.MustCompile(`^(.*)/etc/opt/remi/(php[^/]*)/php\.d$`)
	pleskIniDir    = regexp.MustCompile(`^(.*)/opt/plesk/php/[^/]+/etc/php\.d$`)
	directAdminPHP = regexp.MustCompile(`^(.*)/usr/local/php[0-9][^/]*$`)
)

// mayHavePHP finds the PHP that reads dir. Most stacks keep both in one tree.
func mayHavePHP(dir string) bool {
	if m := debianIniDir.FindStringSubmatch(dir); m != nil {
		return platform.MayHaveDebianPHP(m[1]+"/", m[2], m[3])
	}
	return platform.MayHavePHP(phpInstallRoot(dir))
}

func phpInstallRoot(dir string) string {
	if m := remiIniDir.FindStringSubmatch(dir); m != nil {
		return filepath.Join(m[1]+"/", "opt/remi", m[2], "root")
	}
	return filepath.Dir(filepath.Dir(dir))
}

// PoolSettingsSuffice checks whether a verified PHP-FPM pool setting can
// stand in for the missing ini. Other handlers never see the pool settings,
// and web server or site settings can still replace them.
func PoolSettingsSuffice(iniDir, script string) bool {
	aliases, err := iniDirAliases(iniDir)
	if err != nil && !isAbsent(err) {
		return false
	}
	for _, dir := range aliases {
		if len(refusedBy(dir, script)) != 0 {
			return false
		}
		if m := debianIniDir.FindStringSubmatch(dir); m != nil {
			if m[3] != "fpm" {
				return false
			}
			continue
		}
		includeCLI := dir != rhelIniDir && !remiIniDir.MatchString(dir)
		if platform.MayHavePHPOutsideFPM(phpInstallRoot(dir), includeCLI) {
			return false
		}
	}
	return true
}

// UnconfiguredIniDirs lists installed PHP versions with no Shield setting at
// all that could load it. A setting another file overrides is the operator's
// choice, not a gap.
func UnconfiguredIniDirs(globs []string) []string {
	var dirs []string
	for _, dir := range iniDirectories(globs) {
		if !dir.installed || !dir.readable {
			continue
		}
		if CanAddIni(dir.path, globs) {
			dirs = append(dirs, dir.path)
		}
	}
	return dirs
}

// CanAddIni checks again before publication. A later ini can opt this PHP
// out before the first sync. Locks can also replace earlier per-site settings.
func CanAddIni(dir string, globs []string) bool {
	if _, err := os.Lstat(filepath.Join(dir, IniName)); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, file := range files {
		name := file.Name()
		if !strings.HasSuffix(name, ".ini") {
			continue
		}
		data, err := readConfigFile(filepath.Join(dir, name), maxPHPConfig)
		if err != nil {
			return false
		}
		for _, settings := range prependReadings(data) {
			for _, setting := range settings {
				if setting.ExactKey && (name > IniName || setting.Scoped) {
					return false
				}
			}
		}
	}
	// Pins inherited from other versions can also displace settings in
	// php.ini, PHP-FPM pools or the web server.
	return !slices.ContainsFunc(SharedIniDirs(dir, globs), func(alias string) bool {
		return len(refusedBy(alias, ScriptPath)) != 0
	})
}

// IniCoverage records the Shield ini write time for each discovered PHP
// directory. A missing or ineffective setting has a zero time, and its
// directory is also listed in missing if PHP is still installed there.
// A removed version stays in written because a PHP-FPM started before the
// removal can outlive it. installed is false if only such versions are left.
func IniCoverage(globs []string, script string) (written map[string]time.Time, missing []string, installed bool) {
	written = map[string]time.Time{}
	for _, dir := range iniDirectories(globs) {
		installed = installed || dir.installed
		var at time.Time
		if dir.readable {
			ini, err := os.Lstat(filepath.Join(dir.path, IniName))
			if err == nil && ini.Mode().IsRegular() && IniDirLoadsShield(dir.path, script) &&
				!slices.ContainsFunc(dir.aliases, func(alias string) bool { return len(refusedBy(alias, script)) != 0 }) {
				at = ini.ModTime()
			}
		}
		if dir.installed && at.IsZero() {
			missing = append(missing, dir.path)
		}
		for _, alias := range dir.aliases {
			written[alias] = at
		}
	}
	slices.Sort(missing)
	return written, slices.Compact(missing), installed
}

// ActiveIniDirs limits the account override check to PHP versions that may
// still serve sites. Installation and removal must manage every directory.
func ActiveIniDirs(globs []string, procRoot string) []string {
	var dirs []string
	scan := sync.OnceValues(func() ([]FPMMaster, error) { return FPMMasters(procRoot) })
	for _, dir := range iniDirectories(globs) {
		if !dir.installed {
			masters, scanErr := scan()
			if scanErr == nil && !slices.ContainsFunc(masters, func(m FPMMaster) bool {
				return m.IniDir != "" && slices.Contains(dir.aliases, m.IniDir)
			}) {
				continue
			}
		}
		dirs = append(dirs, dir.path)
	}
	return dirs
}

type iniDirectory struct {
	path      string
	aliases   []string
	installed bool
	readable  bool
}

func iniDirectories(globs []string) []iniDirectory {
	var out []iniDirectory
	for _, pattern := range globs {
		dirs, err := iniCandidates(pattern)
		if err != nil {
			out = append(out, iniDirectory{path: pattern, installed: true})
			continue
		}
		for _, dir := range dirs {
			aliases, err := iniDirAliases(dir)
			present := err != nil && !isAbsent(err) || slices.ContainsFunc(aliases, mayHavePHP)
			if present || err == nil {
				out = append(out, iniDirectory{path: dir, aliases: aliases, installed: present, readable: err == nil})
			}
		}
	}
	return out
}

// Only the version component varies. filepath.Glob silently drops unreadable
// installations, which would let the response switch off a plugin there.
func iniCandidates(pattern string) ([]string, error) {
	i := strings.IndexAny(pattern, "*?[")
	if i < 0 {
		// A PHP executable alone may belong to another stack. A system
		// php.ini identifies RHEL PHP even if its scan directory is gone.
		if _, err := os.Lstat(pattern); isAbsent(err) {
			if pattern != rhelIniDir {
				return nil, nil
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(pattern), "php.ini")); isAbsent(err) {
				return nil, nil
			}
		}
		return []string{pattern}, nil
	}
	root, _ := filepath.Split(pattern[:i])
	version, rest, _ := strings.Cut(pattern[len(root):], "/")
	entries, err := os.ReadDir(root)
	if isAbsent(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, entry := range entries {
		match, err := filepath.Match(version, entry.Name())
		if err != nil {
			return nil, err
		}
		if match {
			dirs = append(dirs, filepath.Join(root, entry.Name(), rest))
		}
	}
	return dirs, nil
}

// An installation can link its etc or php.d to another installation which
// links it on again. EvalSymlinks loses the intermediate program roots and
// the paths a running PHP-FPM can use for its configuration.
func iniDirAliases(dir string) ([]string, error) {
	aliases := []string{dir}
	prefix, rest := "", dir
	if filepath.IsAbs(dir) {
		prefix = "/"
	}
	for rest != "" {
		part, tail, _ := strings.Cut(rest, "/")
		if part == "" {
			rest = tail
			continue
		}
		path := filepath.Join(prefix, part)
		info, err := os.Lstat(path)
		if err != nil {
			return aliases, err
		}
		if info.IsDir() {
			prefix, rest = path, tail
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return aliases, syscall.ENOTDIR
		}
		// Linux follows at most 40 links during a single lookup.
		if len(aliases) > 40 {
			return aliases, syscall.ELOOP
		}
		target, err := os.Readlink(path)
		if err != nil {
			return aliases, err
		}
		if filepath.IsAbs(target) {
			prefix = "/"
		}
		rest = target + "/" + tail
		aliases = append(aliases, filepath.Join(prefix, rest))
	}
	return aliases, nil
}

func isAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// IniDirLoadsShield checks only the settings in the scan directory. It tells
// enable whether it is updating a live setting or introducing a new one.
func IniDirLoadsShield(dir, script string) bool {
	// CGI and LiteSpeed can start as the site account. RHEL and Remi
	// share their scan directory between privileged and unprivileged PHP.
	m := debianIniDir.FindStringSubmatch(dir)
	if dir == rhelIniDir || remiIniDir.MatchString(dir) || m != nil && (m[3] == "cgi" || m[3] == "litespeed") {
		parent, err := os.Stat(dir)
		if err != nil || parent.Mode().Perm()&0o555 != 0o555 {
			return false
		}
		ini, err := os.Lstat(filepath.Join(dir, IniName))
		if err != nil || ini.Mode().Perm()&0o444 != 0o444 {
			return false
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	// Keep the two PHP readings separate across files. An override in
	// just one version still invalidates coverage.
	var loaded [2]bool
	installed := false
	for _, file := range files {
		name := file.Name()
		if !strings.HasSuffix(name, ".ini") {
			continue
		}
		if name == IniName {
			if !file.Type().IsRegular() {
				return false
			}
			installed = true
		}
		data, err := readConfigFile(filepath.Join(dir, name), 64<<10)
		if err != nil {
			return false
		}
		for i, settings := range prependReadings(data) {
			for _, setting := range settings {
				if !setting.ExactKey {
					continue
				}
				if setting.Scoped {
					if setting.Value != script {
						return false
					}
				} else if name >= IniName {
					loaded[i] = setting.Value == script
				}
			}
			if name == IniName && !loaded[i] {
				return false
			}
		}
	}
	return installed && loaded[0] && loaded[1]
}

func readConfigFile(path string, limit int64) ([]byte, error) {
	// Check the opened file, including for links changed during discovery.
	// A FIFO must not stall PHP setup while waiting for a writer.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- root-owned PHP or web server configuration.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, _, err := readConfig(f, limit)
	return data, err
}

func readConfig(f *os.File, limit int64) ([]byte, time.Time, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, time.Time{}, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if int64(len(data)) > limit {
		return nil, time.Time{}, os.ErrInvalid
	}
	// Package installs can preserve an old mtime on a new configuration.
	return data, platform.FileChanged(info), nil
}

// INISetting spans one statement, which may start or end mid-line.
type INISetting struct {
	Start, End int
	Value      string
	Scoped     bool
	ExactKey   bool // A literal name reached before any malformed key.
	Expression bool // The setting wins over earlier ones, but its text is not a literal path.
	OldOnly    bool // Only PHP versions before 8 read this setting.
	section    string
}

// iniLineEnd ends a line where PHP does: at a line feed, a carriage return or
// both together.
func iniLineEnd(data []byte, start int) int {
	n := bytes.IndexAny(data[start:], "\r\n")
	if n < 0 {
		return len(data)
	}
	end := start + n + 1
	if data[end-1] == '\r' && end < len(data) && data[end] == '\n' {
		end++
	}
	return end
}

// INILines yields the lines PHP reads from an ini file, with their endings.
func INILines(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for start := 0; start < len(data); {
			end := iniLineEnd(data, start)
			if !yield(data[start:end]) {
				return
			}
			start = end
		}
	}
}

// INIBlocks splits at physical line breaks that end a statement in both
// PHP readings. A whole block can be commented out without changing how
// either version parses the next one.
func INIBlocks(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		current, old := iniScanner{data: data}, iniScanner{data: data, old: true}
		for start, i, j := 0, 0, 0; i < len(data); {
			i, _ = current.statement(i)
			if i != len(data) && !current.lineBreak(i-1) {
				continue
			}
			for j < i {
				j, _ = old.statement(j)
			}
			if i == j {
				if !yield(data[start:i]) {
					return
				}
				start = i
			}
		}
	}
}

func prependReadings(data []byte) [2][]INISetting {
	return [2][]INISetting{
		iniScanner{data: data}.prependSettings(),
		iniScanner{data: data, old: true}.prependSettings(),
	}
}

// conflictingValue replaces the values of overlapping settings that differ, so
// that neither the Shield, a known plugin nor an empty value can stand in for
// the other reading. No prelude path may hold a line break.
const conflictingValue = "\n"

// PrependSettings reads literal prepend assignments the way PHP does.
// Expressions stay literal and cannot establish the identity of a plugin. PHP
// versions disagree about some quotes. A setting that is live in either
// reading is returned, and then none of them counts as exact.
func PrependSettings(data []byte) []INISetting {
	readings := prependReadings(data)
	out, old := readings[0], readings[1]
	if slices.Equal(out, old) {
		return out
	}
	for i := range old {
		old[i].OldOnly = true
	}
	all := slices.Concat(out, old)
	slices.SortStableFunc(all, func(a, b INISetting) int { return cmp.Compare(a.Start, b.Start) })
	merged := all[:0]
	for _, o := range all {
		o.ExactKey = false
		if n := len(merged); n > 0 && o.Start < merged[n-1].End {
			last := &merged[n-1]
			last.End, last.Scoped = max(last.End, o.End), last.Scoped || o.Scoped
			last.Expression = last.Expression || o.Expression
			if last.Value != o.Value {
				last.Value = conflictingValue
			}
			continue
		}
		merged = append(merged, o)
	}
	return merged
}

// INISection returns the conditional section in effect after heading, or "" for
// PHP's global settings. An ordinary heading does not end a section. A name
// that starts with PATH or HOST opens one. PHP joins quoted fragments before
// comparing the prefix. Treat an unresolved prefix as possibly conditional.
func INISection(heading []byte, current string) string {
	name := heading[1:]
	var prefix [4]byte
	var quote byte
	n := 0
	for _, c := range name {
		switch {
		case c == quote && quote != 0:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		// PHP drops some blanks next to a quoted fragment.
		case c == '$' || c == '\\' && quote == '"' || quote == 0 && (c == ' ' || c == '\t') && bytes.ContainsAny(name, `"'`):
			return string(heading)
		default:
			prefix[n] = c
			n++
		}
		if n == len(prefix) {
			break
		}
	}
	if bytes.EqualFold(prefix[:], []byte("PATH")) || bytes.EqualFold(prefix[:], []byte("HOST")) {
		return string(heading)
	}
	return current
}

func (s iniScanner) prependSettings() []INISetting {
	var out []INISetting
	var section string
	reachable := true
	for start, end := 0, 0; start < len(s.data); start = end {
		var malformed bool
		end, malformed = s.statement(start)
		reachable = reachable && !malformed
		raw := s.data[start:end]
		if start == 0 {
			raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
		}
		line := bytes.Trim(raw, " \t\r\n")
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			section = INISection(line, section)
			continue
		}
		key, rest, ok := bytes.Cut(raw, []byte("="))
		key = bytes.Trim(key, " \t")
		if !ok || !bytes.EqualFold(key, []byte("auto_prepend_file")) {
			continue
		}
		from := end - len(rest)
		to, _ := s.value(from)
		// Other whitespace can be part of the actual filename.
		value := bytes.TrimLeft(s.data[from:to], " \t")
		// PHP drops trailing blanks only before a line end, a comment or
		// after a double quote.
		if trimmed := bytes.TrimRight(value, " \t"); s.lineBreak(to) || s.at(to) == ';' || bytes.HasSuffix(trimmed, []byte("\"")) {
			value = trimmed
		}
		target, expression := prependValue(value, s.old)
		out = append(out, INISetting{
			Start: start, End: end, Value: target, Scoped: section != "", Expression: expression,
			ExactKey: reachable && string(key) == "auto_prepend_file", section: section,
		})
	}
	return out
}

// Keep expressions for reporting. Resolving them here would require the
// PHP worker's environment, and the raw spelling can name another file.
func prependValue(value []byte, old bool) (string, bool) {
	n := len(value)
	if n >= 2 && value[n-1] == value[0] {
		switch value[0] {
		case '\'':
			if bytes.IndexByte(value[1:], '\'') == n-2 {
				return string(value[1 : n-1]), false
			}
		case '"':
			if (iniScanner{data: value, old: old}).quoted(1) == n {
				s := string(value[1 : n-1])
				return s, strings.Contains(s, "${") || strings.Contains(s, `\\`) ||
					strings.Contains(s, `\"`) || strings.Contains(s, `\$`)
			}
		}
	}
	s := string(value)
	return s, strings.Contains(s, "${") || strings.ContainsAny(s, `"'&|^~!()`)
}
