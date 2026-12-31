package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
)

const (
	// phpTailLexBytes bounds what is read in all to learn how the tail of a
	// large file opens. Past it the tail is judged by guesses.
	phpTailLexBytes = 64 << 20
	phpLexChunk     = 64 << 10
	// phpLexLookahead is the longest heredoc opener the lexer follows.
	phpLexLookahead = 4 << 10
	phpLexDepth     = 256
)

// phpDialect says how a server reads PHP. The zero value is PHP 8 with
// short tags.
type phpDialect uint8

const (
	phpNoShortTags  phpDialect = 1 << iota // "<?" alone is text
	phpHashComment                         // "#[" opens a comment, until PHP 7.4
	phpPlainHeredoc                        // a heredoc label closes only alone on its line, until PHP 7.2
	phpDialects
)

// Lexer modes. A quote is its own mode.
const (
	phpModeHTML         = 'h'
	phpModeCode         = 'p'
	phpModeBrace        = '{' // code inside a string
	phpModeHeredoc      = '<'
	phpModeNowdoc       = 'n'
	phpModeLineComment  = '/'
	phpModeBlockComment = '*'
)

// The prefix reader, PHP region mask and string skipper share one lexer.
// While streaming, only open heredoc lines survive a chunk change.
type phpLexer struct {
	modes     []byte       // innermost last
	heredocs  []phpHeredoc // innermost last
	lineStart bool         // only spaces so far on this heredoc line
	dialect   phpDialect
	seen      phpDialect // dialects that read this file differently
	stream    bool       // only a bounded lookahead is available
}

type phpHeredoc struct {
	opener, label string
	body          int
}

// phpLexToken is what the next bytes do. pop comes before push.
type phpLexToken struct {
	width     int
	plain     bool // a run of ordinary bytes, safe to split anywhere
	pop       bool
	push      byte
	label     string
	lineStart bool
	mask      bool // hide this token from the PHP 8 reader
}

var phpLexSpecial = func() (special [256]bool) {
	for _, c := range []byte("<?'\"`\\/*#{}$_\r\n") {
		special[c] = true
	}
	return special
}()

// The stream reader supplies phpLexLookahead bytes from i unless the file
// ends sooner. Only streaming can run out of lookahead and return false.
func (l *phpLexer) lexToken(code string, i int) (token phpLexToken, ok bool) {
	rest := code[i:]
	mode := l.modes[len(l.modes)-1]
	switch mode {
	case phpModeHTML:
		width := 0
		switch {
		case !strings.HasPrefix(rest, "<?"):
		case len(rest) >= 5 && strings.EqualFold(rest[2:5], "php") && (len(rest) == 5 || isPHPOpenTagSpace(rest[5])):
			width = 5
		case strings.HasPrefix(rest, "<?="):
			width = 3
		default:
			l.seen |= phpNoShortTags
			if l.dialect&phpNoShortTags != 0 {
				return phpLexToken{width: 2, mask: true}, true
			}
			width = 2
		}
		if width > 0 {
			// A function inside interpolation can output inline HTML.
			// Its next opening tag resumes that same expression.
			if len(l.modes) > 1 {
				return phpLexToken{width: width, pop: true}, true
			}
			return phpLexToken{width: width, push: phpModeCode}, true
		}
	case '\'', '"', '`', phpModeHeredoc, phpModeNowdoc:
		heredoc := mode == phpModeHeredoc || mode == phpModeNowdoc
		switch {
		case heredoc && (rest[0] == '\n' || rest[0] == '\r' || l.lineStart && (rest[0] == ' ' || rest[0] == '\t')):
			return phpLexToken{width: 1, lineStart: true}, true
		case heredoc && l.lineStart && phpHeredocClose(rest, l.heredocs[len(l.heredocs)-1].label):
			width := len(l.heredocs[len(l.heredocs)-1].label)
			keep := l.keepsLabel(code, i, i+width)
			return phpLexToken{width: width, pop: !keep, mask: keep}, true
		case !heredoc && rest[0] == mode:
			return phpLexToken{width: 1, pop: true}, true
		case mode == phpModeNowdoc:
		case rest[0] == '\\' && len(rest) > 1 && (!heredoc || rest[1] != '\n' && rest[1] != '\r'):
			return phpLexToken{width: 2}, true
		case mode != '\'' && strings.HasPrefix(rest, "{$"):
			return phpLexToken{width: 1, push: phpModeBrace}, true
		case mode != '\'' && strings.HasPrefix(rest, "${"):
			return phpLexToken{width: 2, push: phpModeBrace}, true
		}
	case phpModeLineComment:
		if rest[0] == '\n' || rest[0] == '\r' || strings.HasPrefix(rest, "?>") {
			return phpLexToken{pop: true}, true
		}
	case phpModeBlockComment:
		if strings.HasPrefix(rest, "*/") {
			return phpLexToken{width: 2, pop: true}, true
		}
	default:
		if strings.HasPrefix(rest, "#[") {
			l.seen |= phpHashComment
			if l.dialect&phpHashComment != 0 {
				return phpLexToken{width: 2, push: phpModeLineComment, mask: true}, true
			}
		}
		if strings.HasPrefix(rest, "<<<") {
			if l.stream && len(rest) >= phpLexLookahead {
				rest = rest[:phpLexLookahead]
				end := 3
				for end < len(rest) && (strings.IndexByte(" \t'\"", rest[end]) >= 0 || isPHPNameByte(rest[end])) {
					end++
				}
				if end == len(rest) {
					return phpLexToken{}, false
				}
			}
			if label, body, opens := phpHeredocOpen(code, i); opens {
				token := phpLexToken{width: body - i, push: phpModeHeredoc, label: label, lineStart: true}
				if strings.Contains(code[i:body], "'") {
					token.push = phpModeNowdoc
				}
				return token, !l.stream || token.width <= phpLexLookahead
			}
		}
		switch {
		case isPHPQuote(rest[0]) || rest[0] == '`':
			return phpLexToken{width: 1, push: rest[0]}, true
		case strings.HasPrefix(rest, "/*"):
			return phpLexToken{width: 2, push: phpModeBlockComment}, true
		case isPHPLineCommentStart(code, i):
			return phpLexToken{width: 1, push: phpModeLineComment}, true
		case mode == phpModeBrace && strings.HasPrefix(rest, "?>"):
			return phpLexToken{width: 2, push: phpModeHTML}, true
		case mode == phpModeCode && len(l.modes) > 1 && strings.HasPrefix(rest, "?>"):
			return phpLexToken{width: 2, pop: true}, true
		case mode == phpModeBrace && rest[0] == '{':
			return phpLexToken{width: 1, push: phpModeBrace}, true
		case mode == phpModeBrace && rest[0] == '}':
			return phpLexToken{width: 1, pop: true}, true
		}
	}
	width := 1
	for width < min(len(rest), 64) && !phpLexSpecial[rest[width]] {
		width++
	}
	return phpLexToken{width: width, plain: true}, true
}

// Before PHP 7.3 a closing label with indentation or a suffix was body text.
func (l *phpLexer) keepsLabel(code string, i, end int) bool {
	indented := i > 0 && (code[i-1] == ' ' || code[i-1] == '\t')
	rest := strings.TrimPrefix(code[end:], ";")
	if !indented && (rest == "" || rest[0] == '\n' || rest[0] == '\r') {
		return false
	}
	l.seen |= phpPlainHeredoc
	return l.dialect&phpPlainHeredoc != 0
}

func (l *phpLexer) advance(code string, i int, token phpLexToken) bool {
	if token.pop {
		if mode := l.modes[len(l.modes)-1]; mode == phpModeHeredoc || mode == phpModeNowdoc {
			l.heredocs = l.heredocs[:len(l.heredocs)-1]
		}
		l.modes = l.modes[:len(l.modes)-1]
	}
	if token.push != 0 {
		if l.stream && len(l.modes) == phpLexDepth {
			return false
		}
		l.modes = append(l.modes, token.push)
	}
	if token.label != "" {
		h := phpHeredoc{label: token.label, body: i + token.width}
		if l.stream {
			// A slice into a chunk would pin the entire chunk.
			h.opener, h.label = strings.Clone(code[i:h.body]), strings.Clone(h.label)
		}
		l.heredocs = append(l.heredocs, h)
	}
	l.lineStart = token.lineStart
	return true
}

// view makes the ordinary PHP 8 scanner read src as this server would.
// Change only the markers the server treats differently, in their actual
// lexical context. All byte and line offsets stay the same.
func (d phpDialect) view(src string) string {
	if d == 0 {
		return src
	}
	l := phpLexer{modes: []byte{phpModeHTML}, dialect: d}
	var out []byte
	for i := 0; i < len(src); {
		token, _ := l.lexToken(src, i)
		if token.mask {
			if out == nil {
				out = []byte(src)
			}
			switch l.modes[len(l.modes)-1] {
			case phpModeHeredoc, phpModeNowdoc:
				out[i] = '.'
			default:
				out[i+1] = ' ' // disable "<?" or turn "#[" into a comment
			}
		}
		l.advance(src, i, token)
		i += token.width
	}
	if out == nil {
		return src
	}
	return string(out)
}

// opening returns source that brings a lexer to this state.
func (l *phpLexer) opening() string {
	var b strings.Builder
	heredocs := l.heredocs
	for i, mode := range l.modes {
		switch mode {
		case phpModeHTML:
			if i != 0 {
				b.WriteString("?>")
			}
		case phpModeCode:
			b.WriteString("<?php\n")
		case phpModeBrace:
			if l.modes[i-1] != phpModeBrace {
				b.WriteString("{$x;")
			} else {
				b.WriteByte('{')
			}
		case phpModeHeredoc, phpModeNowdoc:
			b.WriteString(heredocs[0].opener)
			heredocs = heredocs[1:]
			if i == len(l.modes)-1 && !l.lineStart {
				b.WriteByte('.')
			}
		case phpModeLineComment:
			b.WriteString("//")
		case phpModeBlockComment:
			b.WriteString("/*")
		default:
			b.WriteByte(mode)
		}
	}
	return b.String()
}

// A prefix reading also covers servers that differ only on markers this
// reading never met. The tail can still distinguish those servers.
type phpPrefixReading struct {
	dialect, seen phpDialect
	opening       string
	halted        bool
}

type phpTailScan struct {
	f            io.ReaderAt
	head, tail   string
	offset, left int64
	readFailed   bool
	keepGuesses  bool   // a guess may count as Critical, to rule that out
	digest       string // the same bytes must support every reading
	readings     []phpPrefixReading
}

func (s *phpTailScan) source(d phpDialect) (string, bool) {
	for _, r := range s.readings {
		if (d^r.dialect)&r.seen == 0 {
			return d.view(r.opening + s.tail), !r.halted
		}
	}
	if s.left < s.offset || s.readFailed {
		return "", false
	}
	s.left -= s.offset
	r, ok := s.opening(d)
	if !ok {
		return "", false
	}
	s.readings = append(s.readings, r)
	return d.view(r.opening + s.tail), !r.halted
}

// opening returns the text that puts the tail in its original context,
// including the start of any token cut by the window boundary.
func (s *phpTailScan) opening(dialect phpDialect) (phpPrefixReading, bool) {
	// Use the very bytes being scored, including for lookahead. Only the
	// gap needs another read. A short gap must never run into the tail.
	h := sha256.New()
	src := io.TeeReader(io.MultiReader(strings.NewReader(s.head),
		io.NewSectionReader(s.f, int64(len(s.head)), s.offset-int64(len(s.head)))), h)
	chunk := make([]byte, min(phpLexChunk, s.offset))
	l := phpLexer{modes: []byte{phpModeHTML}, dialect: dialect, stream: true}
	r := phpPrefixReading{dialect: dialect}
	code, i := "", 0
	unread := s.offset
	for left := s.offset; ; {
		if unread > 0 && len(code)-i < phpLexLookahead {
			n, err := io.ReadFull(src, chunk[:min(int64(len(chunk)), unread)])
			if err != nil {
				s.readFailed = true
				return r, false
			}
			unread -= int64(n)
			// The bytes before "<<<" matter too.
			from := max(i-3, 0)
			code, i = code[from:]+string(chunk[:n]), i-from
			if unread == 0 {
				code += s.tail[:min(len(s.tail), phpLexLookahead)]
			}
		}
		var token phpLexToken
		if left > 0 {
			// A top-level compiler halt can leave arbitrary archive data
			// behind. Treat it as untrusted even if the keyword straddles
			// the cut or the parentheses follow a long comment.
			if code[i] == '_' && l.modes[len(l.modes)-1] == phpModeCode && possiblePHPHalt(code, i) {
				r.halted = true
			}
			var ok bool
			if token, ok = l.lexToken(code, i); !ok {
				return r, false
			}
			// A batch of ordinary bytes is not a token crossing the
			// cut. Replaying it could score code from the gap.
			if token.plain && int64(token.width) > left {
				token.width = int(left)
			}
		}
		if int64(token.width) > left || left == 0 {
			_, _ = io.WriteString(h, s.tail)
			digest := hex.EncodeToString(h.Sum(nil))
			if s.digest != "" && s.digest != digest {
				s.readFailed = true
				return r, false
			}
			s.digest = digest
			opening := l.opening()
			switch l.modes[len(l.modes)-1] {
			case phpModeHeredoc, phpModeNowdoc:
				if l.lineStart && (code[i-1] == ' ' || code[i-1] == '\t') {
					opening += " " // indentation matters before PHP 7.3
				}
			case phpModeCode, phpModeBrace:
				before := code[max(i-3, 0):i]
				shifts := len(before) - len(strings.TrimRight(before, "<"))
				if shifts == 3 {
					shifts = 6 // no longer run opens a heredoc
				}
				opening += strings.Repeat("<", shifts)
			}
			r.opening, r.seen = opening+code[i:i+int(left)], l.seen
			return r, true
		}
		if !l.advance(code, i, token) {
			return r, false
		}
		i += token.width
		left -= int64(token.width)
	}
}

func possiblePHPHalt(code string, i int) bool {
	const keyword = "__halt_compiler"
	end := i + len(keyword)
	return hasPrefixFoldASCII(code[i:], keyword) &&
		(end == len(code) || !isPHPNameByte(code[end])) &&
		(i == 0 || code[i-1] != '\\') && yaraFunctionCall(code, i)
}

// phpTailUnquoted turns everything that can hide code into spaces.
var phpTailUnquoted = strings.NewReplacer("'", " ", `"`, " ", "`", " ", "/*", " ", "//", " ", "#", " ",
	"<<<", " ", "<?php", " ", "<?=", " ", "<?", " ", "?>", ";")
