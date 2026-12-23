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
			if !setting.ExactKey {
				continue
			}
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

// INIStatements keeps each assignment together, including line endings
// inside quoted fragments. Comments still end at the first physical break.
func INIStatements(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for start := 0; start < len(data); {
			end := iniLineEnd(data, start)
			line := data[start:end]
			if start == 0 {
				line = bytes.TrimPrefix(line, []byte("\ufeff"))
			}
			line = bytes.TrimLeft(line, " \t")
			if len(line) > 0 && line[0] != '#' && line[0] != '[' {
				if i := bytes.IndexAny(line, ";="); i >= 0 && line[i] == '=' {
					value := end - len(line) + i + 1
					end = iniLineEnd(data, iniValueEnd(data, value))
				}
			}
			if !yield(data[start:end]) {
				return
			}
			start = end
		}
	}
}

// A quote can start anywhere in the value, including after another quote.
func iniValueEnd(data []byte, start int) int {
	for i := start; i < len(data); i++ {
		switch data[i] {
		case ';', '\r', '\n':
			return i
		case '\'', '"':
			i = iniQuoteEnd(data, i)
		}
	}
	return len(data)
}

func iniQuoteEnd(data []byte, start int) int {
	quote := data[start]
	for i := start + 1; i < len(data); i++ {
		if data[i] == quote {
			return i
		}
		// In single quotes even a trailing backslash is literal.
		if quote == '"' && data[i] == '\\' {
			i++
		}
	}
	return len(data)
}

// PrependSettings reads literal prepend assignments outside comments and
// quoted values belonging to other directives. Expressions stay literal and
// cannot establish the identity of a plugin.
func PrependSettings(data []byte) []INISetting {
	var out []INISetting
	scoped := false
	var section string
	end := 0
	for raw := range INIStatements(data) {
		start := end
		end += len(raw)
		if start == 0 {
			raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
		}
		line := bytes.Trim(raw, " \t\r\n")
		if len(line) == 0 || line[0] == ';' || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			if close := bytes.IndexByte(line, ']'); close >= 0 {
				line = line[:close+1]
			}
			section = string(line)
			upper := strings.ToUpper(section)
			scoped = strings.HasPrefix(upper, "[PATH=") || strings.HasPrefix(upper, "[HOST=")
			continue
		}
		key, value, ok := bytes.Cut(line, []byte("="))
		key = bytes.Trim(key, " \t")
		if !ok || !bytes.EqualFold(key, []byte("auto_prepend_file")) {
			continue
		}
		// Other whitespace can be part of the actual filename.
		value = bytes.Trim(value[:iniValueEnd(value, 0)], " \t")
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && iniQuoteEnd(value, 0) == len(value)-1 {
			value = value[1 : len(value)-1]
		}
		out = append(out, INISetting{
			Start: start, End: end, Value: string(value), Scoped: scoped,
			ExactKey: string(key) == "auto_prepend_file", section: section,
		})
	}
	return out
}
