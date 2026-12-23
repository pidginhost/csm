package phpshield

import (
	"bytes"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
// directory. A missing or ineffective setting has a zero time and its
// directory is also listed in the second result.
func IniCoverage(globs []string, script string) (map[string]time.Time, []string) {
	var out []string
	all := map[string]time.Time{}
	for _, pattern := range globs {
		matches, _ := filepath.Glob(pattern)
		for _, dir := range matches {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				continue
			}
			ini, err := os.Lstat(filepath.Join(dir, IniName))
			if err != nil || !ini.Mode().IsRegular() || !iniDirLoadsShield(dir, script) {
				all[dir] = time.Time{}
				out = append(out, dir)
				continue
			}
			all[dir] = ini.ModTime()
		}
	}
	slices.Sort(out)
	return all, slices.Compact(out)
}

func iniDirLoadsShield(dir, script string) bool {
	files, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	loaded, installed := false, false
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
		settings, err := readPrependSettings(filepath.Join(dir, name))
		if err != nil {
			return false
		}
		for _, setting := range settings {
			if setting.Scoped {
				if setting.Value != script {
					return false
				}
			} else if name >= IniName {
				loaded = setting.Value == script
			}
		}
		if name == IniName && !loaded {
			return false
		}
	}
	return loaded && installed
}

func readPrependSettings(path string) ([]INISetting, error) {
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
	return PrependSettings(data), nil
}

// INISetting includes the complete physical lines, including a quoted value
// that spans several lines.
type INISetting struct {
	Start, End int
	Value      string
	Scoped     bool
	ExactKey   bool // PHP applies only the literal name. Detection also reports case variants.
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

// PrependSettings reads literal prepend assignments outside comments and
// quoted values belonging to other directives. Expressions stay literal and
// cannot establish the identity of a plugin.
func PrependSettings(data []byte) []INISetting {
	var out []INISetting
	scoped := false
	var section string
	for start, end := 0, 0; start < len(data); start = end {
		end = iniLineEnd(data, start)
		line := bytes.TrimSpace(data[start:end])
		if len(line) == 0 || line[0] == ';' || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			section = string(line)
			upper := strings.ToUpper(section)
			scoped = strings.HasPrefix(upper, "[PATH=") || strings.HasPrefix(upper, "[HOST=")
			continue
		}
		key, raw, ok := bytes.Cut(data[start:end], []byte("="))
		if !ok {
			continue
		}
		raw = bytes.TrimLeft(raw, " \t")
		value, _, _ := bytes.Cut(raw, []byte(";"))
		value = bytes.TrimSpace(value)
		if len(raw) > 0 && (raw[0] == '"' || raw[0] == '\'') {
			begin := end - len(raw)
			close := begin + 1
			for close < len(data) && data[close] != raw[0] {
				if data[close] == '\\' && close+1 < len(data) && (data[close+1] == raw[0] || data[close+1] == '\\') {
					close++
				}
				close++
			}
			end = iniLineEnd(data, close)
			value = bytes.TrimSpace(data[begin:end])
			if close < len(data) {
				tail := bytes.TrimSpace(data[close+1 : end])
				if len(tail) == 0 || tail[0] == ';' {
					value = data[begin+1 : close]
				}
			}
		}
		key = bytes.TrimSpace(key)
		if bytes.EqualFold(key, []byte("auto_prepend_file")) {
			out = append(out, INISetting{
				Start: start, End: end, Value: string(value), Scoped: scoped,
				ExactKey: string(key) == "auto_prepend_file", section: section,
			})
		}
	}
	return out
}
