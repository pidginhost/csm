package checks

import "strings"

// PHPRequestFlowStructure returns executable PHP with comments, inline HTML,
// and string bodies blanked while preserving byte offsets and line breaks.
// It is suitable for confirming that a dangerous token is PHP syntax rather
// than documentation or sample text stored in a literal. Expressions inside an
// interpolated string stay visible, because PHP runs them. So does a literal
// whose whole value is php://input: the request body is the one request source
// PHP code names with a string.
func PHPRequestFlowStructure(src string) string {
	code := PHPExecutableCode(src)
	return exposePHPInterpolations(stripPHPStringsKeeping(code, isPHPRequestBodyLiteral), code)
}

// PHPCodeOutsideStrings returns src with comments, inline HTML and all strings
// blanked, keeping byte offsets. Reading on from any byte it shows gives the
// same code as reading src from there, whatever came before.
func PHPCodeOutsideStrings(src string) string {
	return stripPHPStringsFromCode(PHPExecutableCode(src))
}

// exposePHPInterpolations returns structure, which is code with its strings
// blanked, with the "{$...}" and "${...}" expressions of double-quoted strings,
// heredocs and backticks put back. Strings and comments inside them are
// blanked like those outside.
func exposePHPInterpolations(structure, code string) string {
	if !strings.Contains(code, "{$") && !strings.Contains(code, "${") {
		return structure
	}
	out := []byte(structure)
	walkPHPInterpolations(code, out, nil, nil)
	return string(out)
}

// Walk the same lexical contexts for both code and variable reads. A dollar
// sign in a double-quoted string can interpolate, but a comment or literal
// inside its nested PHP expression cannot. dollar also gets the context that
// holds the dollar sign, 0 for code outside strings and '{' for an expression
// in a string, and whether the text around it is a shell command in backticks.
func walkPHPInterpolations(code string, out []byte, quoteEnds map[int]int, dollar func(at int, context byte, shell bool)) {
	// The open contexts: 0 is top-level code, '{' an expression in a string,
	// '<' a heredoc and any other byte the quote of a string. Each one ends no
	// later than the heredoc around it.
	type context struct {
		kind  byte
		end   int
		shell bool
		start int
	}
	contexts := []context{{end: len(code)}}
	heredocs := indexPHPHeredocEnds(code)
	for i := 0; i < len(code); {
		current := contexts[len(contexts)-1]
		if i >= current.end {
			contexts = contexts[:len(contexts)-1]
			continue
		}
		if dollar != nil && code[i] == '$' {
			dollar(i, current.kind, current.shell)
		}
		if current.kind != 0 && current.kind != '{' {
			switch {
			case code[i] == '\\':
				i += 2
			case code[i] == current.kind && current.kind != '<':
				if quoteEnds != nil && current.kind == '"' &&
					(code[current.start+1] == '$' || strings.HasPrefix(code[current.start+1:], "{$")) {
					quoteEnds[current.start] = i + 1
				}
				contexts = contexts[:len(contexts)-1]
				i++
			case strings.HasPrefix(code[i:], "{$"), strings.HasPrefix(code[i:], "${"):
				contexts = append(contexts, context{'{', current.end, current.shell, i})
				// The brace of "{$" opens the expression, not a block in it.
				next := i + strings.IndexByte(code[i:], '{') + 1
				if out != nil {
					copy(out[i:next], code[i:next])
				}
				i = next
			default:
				i++
			}
			continue
		}
		if label, body, ok := phpHeredocOpen(code, i); ok {
			end := min(heredocs.find(code, body, label), current.end)
			if strings.Contains(code[i:body], "'") {
				i = end
			} else {
				contexts = append(contexts, context{'<', end, false, i})
				i = body
			}
			continue
		}
		switch {
		case code[i] == '\'':
			end := min(skipPHPString(code, i)+1, len(code))
			if out != nil && current.kind != 0 && isPHPRequestBodyLiteral(code[i:end]) {
				copy(out[i:end], code[i:end])
			}
			i = end
			continue
		case code[i] == '"' || code[i] == '`':
			if end := i + len(`"php://input"`); out != nil && current.kind != 0 && end <= len(code) && isPHPRequestBodyLiteral(code[i:end]) {
				copy(out[i:end], code[i:end])
			}
			contexts = append(contexts, context{code[i], current.end, code[i] == '`', i})
			i++
			continue
		case strings.HasPrefix(code[i:], "/*"):
			end := strings.Index(code[i+2:], "*/")
			if end < 0 {
				return
			}
			i += end + 4
			continue
		case isPHPLineCommentStart(code, i):
			i = skipPHPLineComment(code, i)
			continue
		}
		if current.kind == '{' {
			if out != nil {
				out[i] = code[i]
			}
			switch code[i] {
			case '{':
				contexts = append(contexts, current)
			case '}':
				contexts = contexts[:len(contexts)-1]
			}
		}
		i++
	}
}

func isPHPRequestBodyLiteral(token string) bool {
	if len(token) < 2 || (token[0] != '\'' && token[0] != '"') || token[len(token)-1] != token[0] {
		return false
	}
	return strings.EqualFold(token[1:len(token)-1], "php://input")
}
