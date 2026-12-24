package checks

import (
	"path/filepath"
	"sort"
	"strings"
)

// nginxDirective is one simple or block directive of an nginx
// configuration, tagged with the file and line that set it. BlockID numbers
// a block directive (0 for a simple one) and ParentID names the enclosing
// block (0 when detached or at top level). Block IDs are unique across
// one expanded read.
type nginxDirective struct {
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

// webConfigIssue is one read, include or parse problem of a web server
// configuration. For an include problem File and Line name the including
// file and the include directive; Line is 0 when no real line exists.
type webConfigIssue struct {
	File   string
	Line   int
	Target string
	Reason string
}

// nginxDirectives returns every directive of the nginx configuration at
// path, with include targets expanded in place, and whether every file was
// read and parsed. Relative includes resolve against the main file's
// directory, nginx's configuration prefix.
func nginxDirectives(path string) ([]nginxDirective, bool) {
	out, issues := nginxDirectivesDetailed(path)
	return out, len(issues) == 0
}

// nginxDirectivesDetailed is nginxDirectives plus every problem found.
func nginxDirectivesDetailed(path string) ([]nginxDirective, []webConfigIssue) {
	return nginxDirectivesFrom(auditWebConfigInput{}, path)
}

// nginxDirectivesFrom is nginxDirectivesDetailed reading through in.
func nginxDirectivesFrom(in webConfigInput, path string) ([]nginxDirective, []webConfigIssue) {
	return readNginxDirectives(in, path, nil)
}

// A bounded read is all or nothing. Audit and discovery instead collect
// every issue and continue with the readable siblings.
func readNginxDirectives(in webConfigInput, path string, tokens *int) ([]nginxDirective, []webConfigIssue) {
	prefix, _ := filepath.Split(path)
	if prefix == "" {
		prefix = "."
	}
	r := nginxReader{in: in, tokens: tokens, prefix: strings.TrimSuffix(prefix, string(filepath.Separator)), active: make(map[string]bool)}
	out := r.read(nil, path, 0, nil)
	return out, r.issues
}

type nginxReader struct {
	in     webConfigInput
	prefix string
	active map[string]bool
	issues []webConfigIssue
	nextID int
	tokens *int
}

// issue records a problem with target, blamed on the including directive
// inc when there is one and on the file itself otherwise.
func (r *nginxReader) issue(inc *nginxDirective, target, reason string) {
	i := webConfigIssue{File: target, Target: target, Reason: reason}
	if inc != nil {
		i.File, i.Line = inc.File, inc.Line
	}
	r.issues = append(r.issues, i)
}

func (r *nginxReader) read(dst []nginxDirective, path string, depth int, inc *nginxDirective) []nginxDirective {
	if depth > apacheIncludeMaxDepth {
		r.issue(inc, path, "include depth exceeded")
		return dst
	}
	if r.active[path] {
		r.issue(inc, path, "include cycle")
		return dst
	}
	r.active[path] = true
	defer delete(r.active, path)

	data, err := r.in.ReadFile(path)
	if err != nil {
		r.issue(inc, path, webConfigFailure(err, "unreadable: "+err.Error()))
		return dst
	}
	directives, ok := parseNginxBlocks(string(data), path, inc, &r.nextID, r.tokens)
	if !ok {
		r.issue(nil, path, "malformed configuration")
	}
	for _, d := range directives {
		if r.tokens != nil && len(r.issues) > 0 {
			return dst
		}
		if d.Name != "include" {
			dst = append(dst, d)
			continue
		}
		if d.Block || len(d.Args) != 1 || d.Args[0] == "" {
			r.issue(&d, strings.Join(d.Args, " "), "malformed include")
			if d.Block {
				// Its children still name this block as their parent.
				dst = append(dst, d)
			}
			continue
		}
		target := d.Args[0]
		if !filepath.IsAbs(target) {
			target = joinWebConfigPath(r.prefix, target)
		}
		if !strings.ContainsAny(target, "*?[") {
			dst = r.read(dst, target, depth+1, &d)
			continue
		}
		// An unreadable directory is not an empty one.
		matches, globErr := r.in.Glob(target, nginxIncludeGlob)
		if globErr != nil {
			reason := "include directory unreadable"
			if _, err := matchWebConfigGlob(target, ""); err != nil {
				reason = "invalid include pattern"
			}
			r.issue(&d, target, webConfigFailure(globErr, reason))
		}
		sort.Strings(matches)
		for _, m := range matches {
			if r.tokens != nil && len(r.issues) > 0 {
				return dst
			}
			// nginx cannot read a directory as a configuration file.
			info, err := r.in.Stat(m)
			if err != nil {
				r.issue(&d, m, webConfigFailure(err, "unreadable: "+err.Error()))
				continue
			}
			if info.IsDir() {
				r.issue(&d, m, "include is not a file")
				continue
			}
			dst = r.read(dst, m, depth+1, &d)
		}
	}
	return dst
}

// parseNginxDirectives splits one file into directives with nginx's token
// rules (ngx_conf_read_token): a comment, a quote or a block brace starts
// only at a token boundary, a backslash escapes the next character, and
// "${" stays inside a variable. ok is false wherever nginx would refuse the
// file: an unterminated quote, statement or block, a stray brace or
// semicolon, text glued to a closing quote, or an empty directive name.
func parseNginxDirectives(text, file string) ([]nginxDirective, bool) {
	next := 0
	return parseNginxBlocks(text, file, nil, &next, nil)
}

// Only the outermost scope inherits directly from the include. A malformed
// inner block can also have an empty context, but must stay detached.
func parseNginxBlocks(text, file string, inc *nginxDirective, next, tokens *int) ([]nginxDirective, bool) {
	var out []nginxDirective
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
		if len(words) == 0 || words[0] == "" {
			ok = false
		} else {
			d := nginxDirective{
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
