package phpshield

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// IniName is the scan-directory ini file that loads the Shield.
const IniName = "zzz_csm_shield.ini"

// IniDirGlobs are the PHP ini scan directories the Shield is installed into.
var IniDirGlobs = []string{
	"/opt/cpanel/ea-php*/root/etc/php.d",
	"/opt/alt/php*/etc/php.d",
	"/usr/local/lsws/lsphp*/etc/php.d",
}

// IniCoverage records the Shield ini write time for each discovered PHP
// directory. A missing or ineffective setting has a zero time, and its
// directory is also listed in missing if PHP is still installed there.
// A removed version stays in written because a PHP-FPM started before the
// removal can outlive it. installed is false if only such versions are left.
func IniCoverage(globs []string, script string) (written map[string]time.Time, missing []string, installed bool) {
	written = map[string]time.Time{}
	for _, pattern := range globs {
		matches, _ := filepath.Glob(pattern)
		for _, dir := range matches {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				continue
			}
			present := phpInstalled(dir)
			installed = installed || present
			ini, err := os.Lstat(filepath.Join(dir, IniName))
			if err != nil || !ini.Mode().IsRegular() || !iniDirLoadsShield(dir, script) {
				written[dir] = time.Time{}
				if present {
					missing = append(missing, dir)
				}
				continue
			}
			written[dir] = ini.ModTime()
		}
	}
	slices.Sort(missing)
	return written, slices.Compact(missing), installed
}

// phpProgramDirs are where the EasyApache, alt-php and LiteSpeed packages put
// PHP's programs and Apache modules, relative to the parent of etc/php.d.
var phpProgramDirs = []string{
	"bin", "sbin", "usr/bin", "usr/sbin",
	"usr/lib64/apache2/modules", "usr/lib64/httpd/modules",
	"usr/lib/apache2/modules", "usr/lib/httpd/modules",
}

// phpInstalled reports whether the PHP version that reads iniDir may still be
// installed. The Shield's own ini is in no package, so it keeps the directory
// after PHP is removed. Anything that cannot be inspected counts as installed,
// so that a doubt never hides a PHP version running without the Shield.
func phpInstalled(iniDir string) bool {
	resolved, err := filepath.EvalSymlinks(iniDir)
	if err != nil {
		return true
	}
	// A linked ini directory may belong to an installation elsewhere.
	for _, dir := range []string{iniDir, resolved} {
		for _, sub := range phpProgramDirs {
			if holdsPHP(filepath.Join(filepath.Dir(filepath.Dir(dir)), sub)) {
				return true
			}
		}
	}
	return false
}

func holdsPHP(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return !isAbsent(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		// Each SAPI can be installed alone. These two only build extensions.
		if name == "phpize" || name == "php-config" ||
			!strings.HasPrefix(name, "php") && !strings.HasPrefix(name, "lsphp") && !strings.HasPrefix(name, "libphp") {
			continue
		}
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil && !isAbsent(err) || err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func isAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

func iniDirLoadsShield(dir, script string) bool {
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
		data, err := readINIFile(filepath.Join(dir, name))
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

func readINIFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path) // #nosec G304 -- file in a root-owned PHP ini scan directory.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxINI = 64 << 10
	data, err := io.ReadAll(io.LimitReader(f, maxINI+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxINI {
		return nil, os.ErrInvalid
	}
	return data, nil
}

// INISetting spans one statement, which may start or end mid-line.
type INISetting struct {
	Start, End int
	Value      string
	Scoped     bool
	ExactKey   bool // PHP applies only the literal name. Detection also reports case variants.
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
			i = current.statement(i)
			if i != len(data) && !current.lineBreak(i-1) {
				continue
			}
			for j < i {
				j = old.statement(j)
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

func (s iniScanner) prependSettings() []INISetting {
	var out []INISetting
	scoped := false
	var section string
	for start, end := 0, 0; start < len(s.data); start = end {
		end = s.statement(start)
		raw := s.data[start:end]
		if start == 0 {
			raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
		}
		line := bytes.Trim(raw, " \t\r\n")
		if len(line) == 0 || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			section = string(line)
			upper := strings.ToUpper(section)
			scoped = strings.HasPrefix(upper, "[PATH=") || strings.HasPrefix(upper, "[HOST=")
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
			Start: start, End: end, Value: target, Scoped: scoped, Expression: expression,
			ExactKey: string(key) == "auto_prepend_file", section: section,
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
