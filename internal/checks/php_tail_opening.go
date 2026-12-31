package checks

import (
	"errors"
	"io"
	"strings"
)

const (
	// phpTailLexBytes bounds what is read to learn how the tail of a large
	// file opens. Past it the tail is judged by guesses.
	phpTailLexBytes = 64 << 20
	phpLexChunk     = 64 << 10
	// phpLexLookahead is the longest heredoc opener the lexer follows.
	phpLexLookahead = 4 << 10
	phpLexDepth     = 256
)

// Lexer modes. A quote is its own mode.
const (
	phpModeHTML         = 'h'
	phpModeCode         = 'p'
	phpModeBrace        = '{' // code inside a string
	phpModeHeredoc      = '<'
	phpModeLineComment  = '/'
	phpModeBlockComment = '*'
)

// phpLexer knows how PHP reads the next byte. It holds no source text, so a
// file of any size needs the same memory. It must read PHP as phpCodeRegions
// and skipPHPString do.
// shortcut: an expression in a heredoc counts as its text, upgrade together with phpHeredocEnd.
type phpLexer struct {
	modes         []byte // innermost last
	heredoc       string // opening line of the open heredoc
	label         string
	lineStart     bool // only spaces so far on this heredoc line
	shortTags     bool // "<?" alone opens PHP
	shortTagFound bool
}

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
		case len(rest) >= 5 && strings.EqualFold(rest[2:5], "php") && (len(rest) == 5 || isPHPSpace(rest[5])):
			return phpLexToken{width: 5, push: phpModeCode}, true
		case strings.HasPrefix(rest, "<?="):
			return phpLexToken{width: 3, push: phpModeCode}, true
		default:
			l.shortTagFound = true
			if l.shortTags {
				return phpLexToken{width: 2, push: phpModeCode}, true
			}
		}
	case '\'', '"', '`':
		switch {
		case rest[0] == '\\' && len(rest) > 1:
			return phpLexToken{width: 2}, true
		case rest[0] == mode:
			return phpLexToken{width: 1, pop: true}, true
		case mode != '\'' && strings.HasPrefix(rest, "{$"):
			return phpLexToken{width: 1, push: phpModeBrace}, true
		case mode != '\'' && strings.HasPrefix(rest, "${"):
			return phpLexToken{width: 2, push: phpModeBrace}, true
		}
	case phpModeHeredoc:
		switch {
		case rest[0] == '\n' || rest[0] == '\r':
			return phpLexToken{width: 1, lineStart: true}, true
		case l.lineStart && (rest[0] == ' ' || rest[0] == '\t'):
			return phpLexToken{width: 1, lineStart: true}, true
		case l.lineStart && strings.HasPrefix(rest, l.label) && (len(rest) == len(l.label) || !isPHPIdentifierPart(rest[len(l.label)])):
			return phpLexToken{width: len(l.label), pop: true}, true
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
		if strings.HasPrefix(rest, "<<<") {
			end := strings.IndexFunc(rest[3:], func(r rune) bool {
				return !strings.ContainsRune(" \t'\"", r) && (r >= 0x80 || !isPHPIdentifierPart(byte(r)))
			})
			if end < 0 && len(rest) >= phpLexLookahead {
				return phpLexToken{}, false
			}
			if label, body, opens := phpHeredocOpen(code, i); opens {
				return phpLexToken{width: body - i, push: phpModeHeredoc, label: label, lineStart: true}, body-i <= phpLexLookahead
			}
		}
		switch {
		case isPHPQuote(rest[0]) || rest[0] == '`':
			return phpLexToken{width: 1, push: rest[0]}, true
		case strings.HasPrefix(rest, "/*"):
			return phpLexToken{width: 2, push: phpModeBlockComment}, true
		case isPHPLineCommentStart(code, i):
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

// opening returns source that brings a lexer to this state.
func (l *phpLexer) opening() string {
	var b strings.Builder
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
		case phpModeHeredoc:
			b.WriteString(l.heredoc)
			if !l.lineStart {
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
func phpTailOpening(f io.ReaderAt, offset int64, shortTags bool) (opening string, shortTagFound, ok bool) {
	src := io.NewSectionReader(f, 0, offset+phpLexLookahead)
	chunk := make([]byte, phpLexChunk)
	l := phpLexer{modes: []byte{phpModeHTML}, shortTags: shortTags}
	code, i, ended := "", 0, false
	for left := offset; ; {
		if !ended && len(code)-i < phpLexLookahead {
			n, err := io.ReadFull(src, chunk)
			ended = err != nil
			if ended && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return "", false, false
			}
			// The byte before a token can matter too.
			from := max(i-1, 0)
			code, i = code[from:]+string(chunk[:n]), i-from
		}
		if left > int64(len(code)-i) && ended {
			return "", false, false
		}
		var token phpLexToken
		if left > 0 {
			if token, ok = l.lexToken(code, i); !ok {
				return "", false, false
			}
		}
		if int64(token.width) > left || left == 0 {
			opening = l.opening()
			if mode := l.modes[len(l.modes)-1]; i > 0 && code[i-1] == '<' && (mode == phpModeCode || mode == phpModeBrace) {
				// Behind another "<" no heredoc opens.
				opening += "<<<<"
			}
			return opening + code[i:i+int(left)], l.shortTagFound, true
		}
		if token.pop {
			l.modes = l.modes[:len(l.modes)-1]
		}
		if token.push != 0 {
			if len(l.modes) == phpLexDepth {
				return "", false, false
			}
			l.modes = append(l.modes, token.push)
		}
		if token.push == phpModeHeredoc {
			l.label, l.heredoc = strings.Clone(token.label), strings.Clone(code[i:i+token.width])
		}
		l.lineStart = token.lineStart
		i += token.width
		left -= int64(token.width)
	}
}

// phpTailUnquoted turns everything that can hide code into spaces.
var phpTailUnquoted = strings.NewReplacer("'", " ", `"`, " ", "`", " ", "/*", " ", "//", " ", "#", " ",
	"<<<", " ", "<?php", " ", "<?=", " ", "<?", " ", "?>", ";")

// phpTailSources returns the tail with the text that makes it read as in the
// whole file, or "" when that is not known. A guess may read text as code.
func phpTailSources(f io.ReaderAt, tail string, offset int64) (source string, guesses []string) {
	if offset <= phpTailLexBytes {
		if opening, shortTag, ok := phpTailOpening(f, offset, true); ok {
			if !shortTag {
				return opening + tail, nil
			}
			// Many servers do not open PHP at "<?" alone.
			source = opening + tail
			if other, _, known := phpTailOpening(f, offset, false); known {
				if other != opening {
					guesses = []string{other + tail}
				}
				return source, guesses
			}
		}
	}
	for _, opening := range []string{"", "<?php\n", "<?php '", `<?php "`, "<?php /*"} {
		guesses = append(guesses, opening+tail)
	}
	return source, append(guesses, "<?php\n"+phpTailUnquoted.Replace(tail))
}
