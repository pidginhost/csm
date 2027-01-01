// Package nginxconf parses nginx configuration text without following includes.
package nginxconf

import "strings"

// Directive is one simple or block directive of an nginx
// configuration, tagged with the file and line that set it. BlockID numbers
// a block directive (0 for a simple one) and ParentID names the enclosing
// block (0 when detached or at top level). Block IDs are unique across
// one expanded read. In map and types entries Name holds the first
// value, which may be empty.
type Directive struct {
	Name     string
	Args     []string
	File     string
	Line     int
	Module   string
	Context  string
	Block    bool
	BlockID  int
	ParentID int
}

// ParseBlocks splits a file into directives. Only the outermost scope inherits directly from the include. A malformed
// inner block can also have an empty context, but must stay detached.
func ParseBlocks(text, file string, inc *Directive, next, tokens *int) ([]Directive, bool) {
	var out []Directive
	var words []string
	type scope struct {
		module, context string
		id              int
	}
	scopes := []scope{{}}
	if inc != nil {
		scopes[0] = scope{inc.Module, inc.Context, inc.ParentID}
	}
	start, line, tokLine, first := 0, 1, 1, 1
	lastSpace, needSpace, comment, escaped, variable := true, false, false, false, false
	var quote byte
	ok := true
	statement := func(block bool) {
		parent := scopes[len(scopes)-1]
		child := scope{module: parent.module}
		// nginx takes exactly one result per map key, but any number
		// of extensions after a MIME type. Neither is a directive name.
		allowEmpty := !block && (parent.context == "types" || parent.context == "map" && len(words) == 2)
		if len(words) == 0 || words[0] == "" && !allowEmpty {
			ok = false
		} else {
			d := Directive{
				Name: words[0], Args: words[1:], File: file, Line: first,
				Module: parent.module, Context: parent.context, Block: block,
				ParentID: parent.id,
			}
			if block {
				*next++
				d.BlockID = *next
				child.id, child.context = d.BlockID, d.Name
				if d.Name == "http" || d.Name == "stream" {
					child.module = d.Name
				}
			}
			out = append(out, d)
		}
		if block {
			scopes = append(scopes, child)
		}
		words = nil
	}
	for i := 0; i < len(text); i++ {
		if tokens != nil && !ok {
			return nil, false
		}
		if i > 0 && text[i-1] == '\n' {
			line++
		}
		c := text[i]
		space := c == ' ' || c == '\t' || c == '\r' || c == '\n'
		switch {
		case comment:
			comment = c != '\n'
		case escaped:
			escaped = false
		case needSpace:
			needSpace = false
			switch {
			case space:
				lastSpace = true
			case c == ';' || c == '{':
				statement(c == '{')
				lastSpace = true
			case c == ')':
				// ngx_conf_read_token starts a new token with the closing
				// parenthesis after a quoted condition operand.
				start, tokLine, lastSpace = i, line, false
			default:
				return out, false
			}
		case lastSpace:
			if space {
				continue
			}
			start, tokLine = i, line
			switch c {
			case ';', '{':
				statement(c == '{')
				continue
			case '}':
				// An unfinished statement cannot continue in a sibling.
				if len(words) != 0 {
					ok = false
					words = nil
				}
				if len(scopes) == 1 {
					ok = false
				} else {
					scopes = scopes[:len(scopes)-1]
				}
				continue
			case '#':
				comment = true
				continue
			case '\\':
				escaped = true
			case '"', '\'':
				quote, start = c, i+1
			case '$':
				variable = true
			}
			lastSpace = false
		default:
			if c == '{' && variable {
				continue
			}
			variable = false
			switch {
			case c == '\\':
				escaped = true
				continue
			case c == '$':
				variable = true
				continue
			case quote != 0:
				if c != quote {
					continue
				}
				quote, needSpace = 0, true
			case space || c == ';' || c == '{':
				lastSpace = true
			default:
				continue
			}
			if len(words) == 0 {
				first = tokLine
			}
			if tokens != nil {
				if *tokens == 0 {
					return nil, false
				}
				*tokens--
			}
			words = append(words, nginxUnescape(text[start:i]))
			if c == ';' || c == '{' {
				statement(c == '{')
			}
		}
	}
	return out, ok && len(scopes) == 1 && len(words) == 0 && lastSpace && !needSpace && quote == 0 && !escaped
}

// nginxUnescape decodes a token as nginx copies it: \", \', \\, \t, \r
// and \n are decoded; any other backslash is kept.
func nginxUnescape(token string) string {
	if !strings.Contains(token, "\\") {
		return token
	}
	var b strings.Builder
	for i := 0; i < len(token); i++ {
		if token[i] == '\\' && i+1 < len(token) {
			switch token[i+1] {
			case '"', '\'', '\\':
				i++
			case 't':
				b.WriteByte('\t')
				i++
				continue
			case 'r':
				b.WriteByte('\r')
				i++
				continue
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			}
		}
		b.WriteByte(token[i])
	}
	return b.String()
}
