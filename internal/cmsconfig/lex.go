package cmsconfig

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// errUnsupported marks a file PHP refuses, or that PHP versions and settings
// read differently.
var errUnsupported = errors.New("unsupported PHP source")

type tokenKind uint8

const (
	endOfFile tokenKind = iota
	identifier
	variable
	literal
	operator
	cast
	shell
)

type token struct {
	kind tokenKind
	s    string // name without $, or operator
	v    Value  // literal
}

func (t token) is(op string) bool { return t.kind == operator && t.s == op }

// word reports whether t is the keyword, in any case.
func (t token) word(name string) bool {
	return t.kind == identifier && len(t.s) == len(name) && strings.EqualFold(t.s, name)
}

// PHP keywords and builtins fold ASCII only. Unicode folding can turn a
// user constant into a cast or a magic constant.
func lowerName(name string) string {
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return name
		}
	}
	return strings.ToLower(name)
}

// operators is ordered so that the longest one is found first.
var operators = []string{
	"<=>", "**=", "...", "<<=", ">>=", "===", "!==", "?->", "??=",
	"++", "--", "->", "=>", "::", "==", "!=", "<>", "<=", ">=", "&&", "||", "??", "<<", ">>",
	"+=", "-=", "*=", "/=", ".=", "%=", "&=", "|=", "^=", "**",
}

func isNameStart(c byte) bool {
	return c == '_' || c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isDigit(c byte) bool    { return c >= '0' && c <= '9' }
func isNameByte(c byte) bool { return isNameStart(c) || isDigit(c) }

func nameLength(s string) int {
	if s == "" || !isNameStart(s[0]) {
		return 0
	}
	n := 1
	for n < len(s) && isNameByte(s[n]) {
		n++
	}
	return n
}

type lexer struct {
	rest string
	out  []token
}

func (l *lexer) add(t token) {
	// Bound the token slice before the evaluator starts charging for work.
	if len(l.out) >= maxSteps {
		panic(errLimit)
	}
	l.out = append(l.out, t)
}

func tokenize(src string) ([]token, error) {
	l := &lexer{rest: src}
	return l.run(time.Time{})
}

func (l *lexer) run(deadline time.Time) ([]token, error) {
	if err := l.inlineText(); err != nil {
		return nil, err
	}
	for steps := 0; l.rest != ""; steps++ {
		if steps%1024 == 0 && !deadline.IsZero() && !time.Now().Before(deadline) {
			return nil, errLimit
		}
		if err := l.next(); err != nil {
			return nil, err
		}
		if n := len(l.out); n > 0 && l.out[n-1].word("__halt_compiler") {
			break
		}
	}
	return l.out, nil
}

// EndsAtHalt reports whether PHP running src stops at a __halt_compiler
// statement, so nothing after src runs with it. Source that PHP versions or
// settings read differently does not count.
func EndsAtHalt(src string, deadline time.Time) (halts bool) {
	defer func() {
		if r := recover(); r != nil {
			if err, ok := r.(error); !ok || !errors.Is(err, errLimit) {
				panic(r)
			}
			halts = false
		}
	}()
	l := &lexer{rest: src}
	tokens, err := l.run(deadline)
	last := len(tokens) - 1
	// The archive reader and the PHP lexer must stop at the same call.
	if err != nil || l.rest != "();" || last < 0 || !tokens[last].word("__halt_compiler") {
		return false
	}
	// Anywhere but at the start of a statement the name can be a method or
	// a part of an expression.
	return last == 0 || tokens[last-1].is(";") || tokens[last-1].is("}")
}

// inlineText skips to the next open tag. Tags that only some versions or
// settings honour end the reading.
func (l *lexer) inlineText() error {
	for {
		i := strings.IndexByte(l.rest, '<')
		if i < 0 {
			l.rest = ""
			return nil
		}
		l.rest = l.rest[i:]
		switch lower := strings.ToLower(l.rest[:min(len(l.rest), len("<script"))]); {
		case strings.HasPrefix(lower, "<?="):
			l.rest = l.rest[3:]
			l.add(token{kind: identifier, s: "echo"})
			return nil
		case strings.HasPrefix(lower, "<?php") && (len(l.rest) == 5 || strings.IndexByte(" \t\r\n", l.rest[5]) >= 0):
			l.rest = l.rest[5:]
			return nil
		case strings.HasPrefix(lower, "<?"), strings.HasPrefix(lower, "<%"), lower == "<script":
			return errUnsupported
		}
		l.rest = l.rest[1:]
	}
}

func (l *lexer) next() error {
	s := l.rest
	c := s[0]
	switch {
	case strings.IndexByte(" \t\r\n", c) >= 0:
		l.rest = s[1:]
		return nil
	case strings.HasPrefix(s, "?>"):
		l.add(token{kind: operator, s: ";"})
		l.rest = s[2:]
		return l.inlineText()
	case strings.HasPrefix(s, "#["):
		// An attribute from PHP 8 on, a comment before.
		return errUnsupported
	case c == '#', strings.HasPrefix(s, "//"):
		return l.lineComment()
	case strings.HasPrefix(s, "/*"):
		if i := strings.Index(s[2:], "*/"); i >= 0 {
			l.rest = s[i+4:]
		} else {
			l.rest = ""
		}
		return nil
	case c == '$':
		if n := nameLength(s[1:]); n > 0 {
			l.add(token{kind: variable, s: s[1 : n+1]})
			l.rest = s[n+1:]
			return nil
		}
	case c == '(':
		// PHP recognizes a cast as one token. A comment or newline
		// around the name makes it a parenthesized constant instead.
		rest := strings.TrimLeft(s[1:], " \t")
		n := nameLength(rest)
		if name := lowerName(rest[:n]); casts[name] {
			if after, ok := strings.CutPrefix(strings.TrimLeft(rest[n:], " \t"), ")"); ok {
				l.add(token{kind: cast, s: "(" + name + ")"})
				l.rest = after
				return nil
			}
		}
	case isNameStart(c), c == '\\' && nameLength(s[1:]) > 0:
		l.name()
		return nil
	case isDigit(c), c == '.' && len(s) > 1 && isDigit(s[1]):
		l.number()
		return nil
	case c == '\'':
		return l.singleQuoted()
	case c == '"':
		body, err := l.quoted('"')
		if err != nil {
			return err
		}
		v, err := decodeDouble(body)
		l.add(token{kind: literal, v: v})
		return err
	case c == '`':
		if _, err := l.quoted('`'); err != nil {
			return err
		}
		l.add(token{kind: shell})
		return nil
	case strings.HasPrefix(s, "<<<"):
		if done, err := l.heredoc(); done || err != nil {
			return err
		}
	}
	for _, op := range operators {
		if strings.HasPrefix(s, op) {
			l.add(token{kind: operator, s: op})
			l.rest = s[len(op):]
			return nil
		}
	}
	if strings.IndexByte("=+-*/%.,;:?!<>&|^~@()[]{}$\\", c) < 0 {
		return errUnsupported
	}
	l.add(token{kind: operator, s: s[:1]})
	l.rest = s[1:]
	return nil
}

func (l *lexer) lineComment() error {
	i := 0
	for i < len(l.rest) && l.rest[i] != '\n' && l.rest[i] != '\r' && !strings.HasPrefix(l.rest[i:], "?>") {
		// Before PHP 7 asp_tags decides whether this closes the code.
		if strings.HasPrefix(l.rest[i:], "%>") {
			return errUnsupported
		}
		i++
	}
	l.rest = l.rest[i:]
	return nil
}

func (l *lexer) name() {
	n := 0
	for {
		if l.rest[n:] != "" && l.rest[n] == '\\' && nameLength(l.rest[n+1:]) > 0 {
			n++
		}
		size := nameLength(l.rest[n:])
		if size == 0 {
			break
		}
		n += size
	}
	name := l.rest[:n]
	l.rest = l.rest[n:]
	l.add(token{kind: identifier, s: name})
}

func (l *lexer) number() {
	s := l.rest
	n := 0
	digits := func(set string) {
		for n < len(s) && (strings.IndexByte(set, s[n]|0x20) >= 0 || isDigit(s[n]) || s[n] == '_') {
			n++
		}
	}
	float := false
	switch {
	case len(s) > 1 && s[0] == '0' && strings.IndexByte("xbo", s[1]|0x20) >= 0:
		n = 2
		digits("abcdef")
	default:
		digits("")
		if n < len(s) && s[n] == '.' && !strings.HasPrefix(s[n:], "..") {
			float = true
			n++
			digits("")
		}
		if n < len(s) && s[n]|0x20 == 'e' {
			i := n + 1
			if i < len(s) && (s[i] == '+' || s[i] == '-') {
				i++
			}
			if i < len(s) && isDigit(s[i]) {
				float = true
				n = i
				digits("")
			}
		}
	}
	v := unknownValue
	if !float {
		// Base 0 reads the PHP prefixes, a leading zero as octal included.
		if parsed, err := strconv.ParseInt(s[:n], 0, 64); err == nil {
			v = intValue(parsed)
		}
	}
	l.add(token{kind: literal, v: v})
	l.rest = s[n:]
}

func (l *lexer) singleQuoted() error {
	var b strings.Builder
	s := l.rest
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			l.add(token{kind: literal, v: String(b.String())})
			l.rest = s[i+1:]
			return nil
		case c == '\\' && i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\'):
			i++
			b.WriteByte(s[i])
		default:
			b.WriteByte(c)
		}
	}
	return errUnsupported
}

// quoted cuts the text up to the closing quote. A quote inside {$...} does not
// close the string, so only expressions without room for one are accepted.
func (l *lexer) quoted(quote byte) (string, error) {
	s := l.rest
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case quote:
			l.rest = s[i+1:]
			return s[1:i], nil
		default:
			n, err := plainExpression(s[i:])
			if err != nil {
				return "", err
			}
			if n > 0 {
				i += n - 1
			}
		}
	}
	return "", errUnsupported
}

// plainExpression returns the length of a {$name[key]->name} or ${name} at the
// start of s, or 0 when there is none. Anything else in braces can run code.
func plainExpression(s string) (int, error) {
	if !strings.HasPrefix(s, "{$") && !strings.HasPrefix(s, "${") {
		return 0, nil
	}
	i := 2
	size := nameLength(s[i:])
	if size == 0 {
		return 0, errUnsupported
	}
	i += size
	for i < len(s) && s[0] == '{' {
		switch {
		case s[i] == '[':
			end := strings.IndexByte(s[i:], ']')
			if end < 0 {
				return 0, errUnsupported
			}
			key := strings.Trim(s[i+1:i+end], `'"`)
			for j := range len(key) {
				if !isNameByte(key[j]) && key[j] != '-' && key[j] != '.' {
					return 0, errUnsupported
				}
			}
			i += end + 1
			continue
		case strings.HasPrefix(s[i:], "->"):
			if n := nameLength(s[i+2:]); n > 0 {
				i += 2 + n
				continue
			}
		}
		break
	}
	if i >= len(s) || s[i] != '}' {
		return 0, errUnsupported
	}
	return i + 1, nil
}

// decodeDouble reads the escapes of a double-quoted string. One with a
// variable in it has no known value.
func decodeDouble(s string) (Value, error) {
	var b strings.Builder
	settled := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '$' && nameLength(s[i+1:]) > 0 || strings.HasPrefix(s[i:], "{$") || strings.HasPrefix(s[i:], "${") {
			settled = false
		}
		if c != '\\' || i+1 == len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch c = s[i]; {
		case strings.IndexByte("ntrvef", c) >= 0:
			b.WriteByte("\n\t\r\v\x1b\f"[strings.IndexByte("ntrvef", c)])
		case c == '\\' || c == '$' || c == '"':
			b.WriteByte(c)
		case c >= '0' && c <= '7':
			n := 1
			for n < 3 && i+n < len(s) && s[i+n] >= '0' && s[i+n] <= '7' {
				n++
			}
			code, err := strconv.ParseUint(s[i:i+n], 8, 16)
			if err != nil {
				return Value{}, errUnsupported
			}
			b.WriteByte(byte(code & 0xff)) // #nosec G115 -- PHP wraps an octal escape to one byte.
			i += n - 1
		case (c == 'x' || c == 'X') && i+1 < len(s) && isHex(s[i+1]):
			n := 1
			if i+2 < len(s) && isHex(s[i+2]) {
				n = 2
			}
			code, err := strconv.ParseUint(s[i+1:i+1+n], 16, 8)
			if err != nil {
				return Value{}, errUnsupported
			}
			b.WriteByte(byte(code)) // #nosec G115 -- parsed as 8 bits.
			i += n
		case strings.HasPrefix(s[i:], "u{"):
			// Plain text before PHP 7.
			settled = false
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	if !settled {
		return unknownValue, nil
	}
	return String(b.String()), nil
}

func isHex(c byte) bool { return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'f' }

// heredoc reads <<<NAME. PHP 7.3 moved the place where one ends, so a text
// that the older rule would end elsewhere is refused.
func (l *lexer) heredoc() (bool, error) {
	s := strings.TrimLeft(l.rest[3:], " \t")
	quote := ""
	if s != "" && (s[0] == '\'' || s[0] == '"') {
		quote, s = s[:1], s[1:]
	}
	n := nameLength(s)
	if n == 0 || !strings.HasPrefix(s[n:], quote) {
		return false, nil
	}
	label := s[:n]
	s = s[n+len(quote):]
	if s == "" || s[0] != '\n' && s[0] != '\r' {
		return false, nil
	}
	body := s
	for {
		i := strings.IndexAny(s, "\r\n")
		if i < 0 {
			return false, errUnsupported
		}
		s = s[i+1:]
		line := strings.TrimLeft(s, " \t")
		if !strings.HasPrefix(line, label) || len(line) > len(label) && isNameByte(line[len(label)]) {
			continue
		}
		after := strings.TrimPrefix(line[len(label):], ";")
		if len(line) != len(s) || after != "" && after[0] != '\n' && after[0] != '\r' {
			return false, errUnsupported
		}
		body = body[:len(body)-len(s)]
		s = s[len(label):]
		break
	}
	if quote != "'" {
		for i := 0; i < len(body); i++ {
			if body[i] == '\\' {
				i++
				continue
			}
			size, err := plainExpression(body[i:])
			if err != nil {
				return false, err
			}
			if size > 0 {
				i += size - 1
			}
		}
	}
	l.add(token{kind: literal, v: unknownValue})
	l.rest = s
	return true, nil
}
