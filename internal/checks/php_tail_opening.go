package checks

import (
	"errors"
	"io"
	"slices"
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

// phpDialect says how a server reads PHP. The zero value is PHP 7.3 or later
// with short tags, with "#[" as in PHP 8.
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

// phpLexer knows how PHP reads the next byte. It keeps no more than the opening
// lines of the open heredocs, so a file of any size needs the same memory. It
// must read PHP as phpCodeRegions and skipPHPNested do.
type phpLexer struct {
	modes     []byte       // innermost last
	heredocs  []phpHeredoc // innermost last
	lineStart bool         // only spaces so far on this heredoc line
	dialect   phpDialect
	seen      phpDialect // dialects that read this file differently
}

type phpHeredoc struct{ opener, label string }

// phpLexToken is what the next bytes do. pop comes before push.
type phpLexToken struct {
	width     int
	pop       bool
	push      byte
	label     string
	lineStart bool
}

var phpLexSpecial = func() (special [256]bool) {
	for _, c := range []byte("<?'\"`\\/*#{}$\r\n") {
		special[c] = true
	}
	return special
}()

// lexToken reads the token at i. code needs phpLexLookahead bytes from there
// unless the file ends sooner. ok is false when that is too short to tell.
func (l *phpLexer) lexToken(code string, i int) (token phpLexToken, ok bool) {
	rest := code[i:]
	mode := l.modes[len(l.modes)-1]
	switch mode {
	case phpModeHTML:
		switch {
		case !strings.HasPrefix(rest, "<?"):
		case len(rest) >= 5 && strings.EqualFold(rest[2:5], "php") && (len(rest) == 5 || isPHPOpenTagSpace(rest[5])):
			return phpLexToken{width: 5, push: phpModeCode}, true
		case strings.HasPrefix(rest, "<?="):
			return phpLexToken{width: 3, push: phpModeCode}, true
		default:
			l.seen |= phpNoShortTags
			if l.dialect&phpNoShortTags == 0 {
				return phpLexToken{width: 2, push: phpModeCode}, true
			}
		}
	case '\'', '"', '`', phpModeHeredoc, phpModeNowdoc:
		heredoc := mode == phpModeHeredoc || mode == phpModeNowdoc
		switch {
		case heredoc && (rest[0] == '\n' || rest[0] == '\r' || l.lineStart && (rest[0] == ' ' || rest[0] == '\t')):
			return phpLexToken{width: 1, lineStart: true}, true
		case heredoc && l.lineStart && l.closesHeredoc(code, i):
			return phpLexToken{width: len(l.heredocs[len(l.heredocs)-1].label), pop: true}, true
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
		}
		if strings.HasPrefix(rest, "<<<") {
			end := 3
			for end < len(rest) && (strings.IndexByte(" \t'\"", rest[end]) >= 0 || isPHPNameByte(rest[end])) {
				end++
			}
			if end == len(rest) && end >= phpLexLookahead {
				return phpLexToken{}, false
			}
			if label, body, opens := phpHeredocOpen(code, i); opens {
				token := phpLexToken{width: body - i, push: phpModeHeredoc, label: label, lineStart: true}
				if strings.Contains(code[i:body], "'") {
					token.push = phpModeNowdoc
				}
				return token, token.width <= phpLexLookahead
			}
		}
		switch {
		case isPHPQuote(rest[0]) || rest[0] == '`':
			return phpLexToken{width: 1, push: rest[0]}, true
		case strings.HasPrefix(rest, "/*"):
			return phpLexToken{width: 2, push: phpModeBlockComment}, true
		case isPHPLineCommentStart(code, i) || rest[0] == '#' && l.dialect&phpHashComment != 0:
			return phpLexToken{width: 1, push: phpModeLineComment}, true
		case mode == phpModeCode && strings.HasPrefix(rest, "?>"):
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
	return phpLexToken{width: width}, true
}

// closesHeredoc reports whether the innermost heredoc ends with the word at i,
// the first one on its line.
func (l *phpLexer) closesHeredoc(code string, i int) bool {
	end := phpHeredocClose(code, i, l.heredocs[len(l.heredocs)-1].label)
	if end < 0 {
		return false
	}
	rest := strings.TrimPrefix(code[end:], ";")
	if code[i-1] != ' ' && code[i-1] != '\t' && (rest == "" || rest[0] == '\n' || rest[0] == '\r') {
		return true
	}
	l.seen |= phpPlainHeredoc
	return l.dialect&phpPlainHeredoc == 0
}

// opening returns source that brings a lexer to this state.
func (l *phpLexer) opening() string {
	var b strings.Builder
	heredocs := l.heredocs
	for i, mode := range l.modes {
		switch mode {
		case phpModeHTML:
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

// phpTailOpening reads f up to offset and returns source to put before the
// bytes there, so that they read as in the whole file. It ends with the start
// of a token that offset cuts.
func phpTailOpening(f io.ReaderAt, offset int64, dialect phpDialect) (opening string, seen phpDialect, ok bool) {
	src := io.NewSectionReader(f, 0, offset+phpLexLookahead)
	chunk := make([]byte, phpLexChunk)
	l := phpLexer{modes: []byte{phpModeHTML}, dialect: dialect}
	code, i, ended := "", 0, false
	for left := offset; ; {
		if !ended && len(code)-i < phpLexLookahead {
			n, err := io.ReadFull(src, chunk)
			ended = err != nil
			if ended && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return "", 0, false
			}
			// The bytes before "<<<" matter too.
			from := max(i-3, 0)
			code, i = code[from:]+string(chunk[:n]), i-from
		}
		if left > int64(len(code)-i) && ended {
			return "", 0, false
		}
		var token phpLexToken
		if left > 0 {
			if token, ok = l.lexToken(code, i); !ok {
				return "", 0, false
			}
		}
		if int64(token.width) > left || left == 0 {
			opening = l.opening()
			if mode := l.modes[len(l.modes)-1]; mode == phpModeCode || mode == phpModeBrace {
				before := code[max(i-3, 0):i]
				shifts := len(before) - len(strings.TrimRight(before, "<"))
				if shifts == 3 {
					shifts = 6 // no longer run opens a heredoc
				}
				opening += strings.Repeat("<", shifts)
			}
			return opening + code[i:i+int(left)], l.seen, true
		}
		if token.pop {
			if mode := l.modes[len(l.modes)-1]; mode == phpModeHeredoc || mode == phpModeNowdoc {
				l.heredocs = l.heredocs[:len(l.heredocs)-1]
			}
			l.modes = l.modes[:len(l.modes)-1]
		}
		if token.push != 0 {
			if len(l.modes) == phpLexDepth {
				return "", 0, false
			}
			l.modes = append(l.modes, token.push)
		}
		if token.label != "" {
			l.heredocs = append(l.heredocs, phpHeredoc{strings.Clone(code[i : i+token.width]), strings.Clone(token.label)})
		}
		l.lineStart = token.lineStart
		i += token.width
		left -= int64(token.width)
	}
}

// phpTailUnquoted turns everything that can hide code into spaces.
var phpTailUnquoted = strings.NewReplacer("'", " ", `"`, " ", "`", " ", "/*", " ", "//", " ", "#", " ",
	"<<<", " ", "<?php", " ", "<?=", " ", "<?", " ", "?>", ";")

// phpTailSources returns the tail behind each opening that a server can read
// it with. If one is not known, there are guesses too, which may read text as
// code.
func phpTailSources(f io.ReaderAt, tail string, offset int64) (sources []string, known bool) {
	var openings []string
	var seen phpDialect
	left := int64(phpTailLexBytes)
	for dialect := range phpDialects {
		if dialect&^seen != 0 {
			continue
		}
		left -= offset
		if known = left >= 0; !known {
			break
		}
		var opening string
		var found phpDialect
		if opening, found, known = phpTailOpening(f, offset, dialect); !known {
			break
		}
		seen |= found
		if !slices.Contains(openings, opening) {
			openings = append(openings, opening)
		}
	}
	if !known {
		openings = append(openings, "", "<?php\n", "<?php '", `<?php "`, "<?php /*")
		sources = append(sources, "<?php\n"+phpTailUnquoted.Replace(tail))
	}
	for _, opening := range openings {
		sources = append(sources, opening+tail)
	}
	return sources, known
}
