package phpshield

import (
	"bytes"
	"iter"
	"strings"
)

// iniScanner finds where PHP starts the next setting. It follows the states of
// zend_ini_scanner.l, because every shortcut is a place to hide a setting: PHP
// can start one in the middle of a line or inside what looks like a string.
// Methods take and return offsets, and return len(data) where PHP stops
// reading. Text after a syntax error still counts as read.
type iniScanner struct {
	data []byte
	old  bool // the quote and variable rules before PHP 8
}

// INIStatements splits data where PHP does and reports whether each statement
// is malformed. old selects the rules before PHP 8.
func INIStatements(data []byte, old bool) iter.Seq2[[]byte, bool] {
	return func(yield func([]byte, bool) bool) {
		for start := 0; start < len(data); {
			end, malformed := iniScanner{data: data, old: old}.statement(start)
			if !yield(data[start:end], malformed) {
				return
			}
			start = end
		}
	}
}

// INIValue returns the part of rest, the statement text after the equals sign,
// that PHP takes for the value.
func INIValue(rest []byte, old bool) []byte {
	end, _ := iniScanner{data: rest, old: old}.value(0)
	return rest[:end]
}

// INILineEnd returns the first line end at or after i where a setting also
// ends. Commenting out less could uncover text that was inside a string. old
// selects the rules before PHP 8.
func INILineEnd(data []byte, i int, old bool) int {
	s := iniScanner{data: data, old: old}
	for i < len(data) && (i == 0 || !s.lineBreak(i-1)) {
		i, _ = s.statement(i)
	}
	return i
}

func (s iniScanner) at(i int) byte {
	if i < len(s.data) {
		return s.data[i]
	}
	return 0
}

func (s iniScanner) skipBlanks(i int) int {
	for i < len(s.data) && (s.data[i] == ' ' || s.data[i] == '\t') {
		i++
	}
	return i
}

func (s iniScanner) lineBreak(i int) bool {
	return i < len(s.data) && (s.data[i] == '\r' || s.data[i] == '\n')
}

func (s iniScanner) labelChar(c byte) bool {
	if c == ']' || c == 0 {
		return s.old
	}
	return strings.IndexByte("=\n\r\t;&|^$~(){}!\"[", c) < 0
}

// statement also reports malformed keys. PHP accepts a bare label, but an
// array offset requires an assignment. Keep scanning for detection even
// when PHP would stop before applying the next setting.
func (s iniScanner) statement(i int) (end int, malformed bool) {
	// A leading BOM is not a label before a section's opening bracket.
	if i == 0 && bytes.HasPrefix(s.data, []byte("\ufeff")) {
		i += len("\ufeff")
	}
	i = s.skipBlanks(i)
	if i == len(s.data) || s.lineBreak(i) || s.data[i] == ';' {
		return iniLineEnd(s.data, i), false
	}
	if s.data[i] == '[' {
		if i = s.skipBlanks(s.bracket(i + 1)); s.lineBreak(i) {
			return iniLineEnd(s.data, i), false
		}
		return i, false
	}
	name := i
	for i < len(s.data) && s.labelChar(s.data[i]) {
		i++
	}
	indexed := i > name && s.at(i) == '['
	if indexed {
		i = s.bracket(i + 1)
	}
	i = s.skipBlanks(i)
	switch {
	case s.at(i) == '=':
		_, next := s.value(i + 1)
		return next, i == name
	case s.lineBreak(i):
		return iniLineEnd(s.data, i), indexed
	case i == name:
		return i + 1, true
	}
	return i, indexed
}

// value returns where the value starting at i ends and where PHP looks for
// the next setting.
func (s iniScanner) value(i int) (end, next int) {
	for i < len(s.data) {
		if end := s.run(i, "$= \t\n\r;&|^~()!\"'\x00", false); end > i {
			i = end
			continue
		}
		switch s.data[i] {
		case '\r', '\n', ';':
			return i, iniLineEnd(s.data, i)
		case '=':
			return i, i
		case 0:
			return i, i + 1
		case '"':
			i = s.quoted(i + 1)
		case '\'':
			n := bytes.IndexByte(s.data[i+1:], '\'')
			if n < 0 {
				return i, len(s.data)
			}
			if n == 0 { // PHP does not take an empty pair for a string.
				return i, i + 1
			}
			i += n + 2
		case '$':
			if s.at(i+1) != '{' {
				return i, i + 1
			}
			i = s.variable(i + 2)
		default:
			i++
		}
	}
	return i, i
}

// bracket returns the offset after the ] that closes a section or an array
// index.
func (s iniScanner) bracket(i int) int {
	for i < len(s.data) {
		if end := s.run(i, "$\n\r;\"']\\", true); end > i {
			i = end
			continue
		}
		switch s.data[i] {
		case ']':
			return i + 1
		case '"':
			i = s.quoted(i + 1)
		case '\'':
			n := bytes.IndexByte(s.data[i+1:], '\'')
			if n <= 0 {
				return len(s.data)
			}
			i += n + 2
		case '$':
			if s.at(i+1) != '{' {
				return len(s.data)
			}
			i = s.variable(i + 2)
		default:
			return len(s.data)
		}
	}
	return i
}

// quoted returns the offset after the double quote that closes a string.
func (s iniScanner) quoted(i int) int {
	first := true // of the string, or of the text after a variable
	for i < len(s.data) {
		variable := s.data[i] == '$' && s.at(i+1) == '{'
		// Older versions take the first byte as it is, even a backslash.
		if s.old && first && s.data[i] != '"' && !variable {
			first = false
			i++
			continue
		}
		first = variable
		switch s.data[i] {
		case '"':
			// Older versions look only at the byte before the quote.
			if s.old && s.data[i-1] == '\\' && i+1 < len(s.data) && !s.lineBreak(i+1) {
				i++
				continue
			}
			return i + 1
		case '$':
			if variable {
				i = s.variable(i + 2)
				continue
			}
			i++
		case '\\':
			// A quote before a line break closes the string even here.
			if s.at(i+1) == '"' && (s.old || i+2 >= len(s.data) || s.lineBreak(i+2)) {
				i++
				continue
			}
			i = min(i+2, len(s.data))
		default:
			i++
		}
	}
	return i
}

// variable returns the offset after the } that closes ${name}.
func (s iniScanner) variable(i int) int {
	for ; i < len(s.data); i++ {
		c := s.data[i]
		if c == '}' {
			return i + 1
		}
		if !s.old && c == ':' && s.at(i+1) == '-' {
			return s.fallback(i + 2)
		}
		if c != 0 && !s.labelChar(c) {
			break
		}
	}
	return len(s.data)
}

func (s iniScanner) fallback(i int) int {
	for i < len(s.data) {
		if end := s.run(i, "$\n\r;\"'}\\", true); end > i {
			i = end
			continue
		}
		switch {
		case s.data[i] == '}':
			return i + 1
		case s.data[i] == '"':
			i = s.quoted(i + 1)
		case s.data[i] == '$' && s.at(i+1) == '{':
			i = s.variable(i + 2)
		default:
			return len(s.data)
		}
	}
	return i
}

// run returns the end of the longest plain text at i. A dollar sign takes the
// next byte with it, or an escaped pair, and PHP picks whichever split of the
// text reaches furthest. Bit n of reach says that split can end n bytes on.
func (s iniScanner) run(i int, special string, escapes bool) int {
	far := i
	for reach := 1; i < len(s.data) && reach != 0; i++ {
		if reach&1 != 0 {
			c := s.data[i]
			if strings.IndexByte(special, c) < 0 {
				reach |= 1 << 1
			}
			if escapes && c == '\\' && i+1 < len(s.data) {
				reach |= 1 << 2
			}
			if c == '$' && s.at(i+1) != 0 && s.at(i+1) != '{' {
				reach |= 1 << 2
				if s.data[i+1] == '\\' && i+2 < len(s.data) {
					reach |= 1 << 3
				}
			}
		}
		reach >>= 1
		if reach&1 != 0 {
			far = i + 1
		}
	}
	return far
}
