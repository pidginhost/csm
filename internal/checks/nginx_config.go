package checks

import (
	"path/filepath"
	"sort"
	"strings"
)

// nginxDirective is one simple or block directive of an nginx
// configuration, tagged with the file and line that set it. BlockID numbers
// a block directive (0 for a simple one) and ParentID names the enclosing
// block (0 at top level); both are unique across one expanded read.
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
	prefix, _ := filepath.Split(path)
	if prefix == "" {
		prefix = "."
	}
	r := nginxReader{prefix: strings.TrimSuffix(prefix, string(filepath.Separator)), active: make(map[string]bool)}
	out := r.read(nil, path, 0, "", "", 0, nil)
	return out, r.issues
}

type nginxReader struct {
	prefix string
	active map[string]bool
	issues []webConfigIssue
	nextID int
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

func (r *nginxReader) read(dst []nginxDirective, path string, depth int, module, context string, parent int, inc *nginxDirective) []nginxDirective {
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

	data, err := osFS.ReadFile(path)
	if err != nil {
		r.issue(inc, path, "unreadable: "+err.Error())
		return dst
	}
	directives, ok := parseNginxBlocks(string(data), path, parent, &r.nextID)
	if !ok {
		r.issue(nil, path, "malformed configuration")
	}
	for _, d := range directives {
		if d.Module == "" {
			d.Module = module
		}
		if d.Context == "" {
			d.Context = context
		}
		if d.Name != "include" {
			dst = append(dst, d)
			continue
		}
		if len(d.Args) != 1 || d.Block {
			r.issue(&d, strings.Join(d.Args, " "), "malformed include")
			continue
		}
		target := d.Args[0]
		if !filepath.IsAbs(target) {
			target = joinWebConfigPath(r.prefix, target)
		}
		if !strings.ContainsAny(target, "*?[") {
			dst = r.read(dst, target, depth+1, d.Module, d.Context, d.ParentID, &d)
			continue
		}
		// An unreadable directory is not an empty one.
		matches, listed := checkedWebConfigGlob(target)
		if !listed {
			r.issue(&d, target, "include directory unreadable")
		}
		sort.Strings(matches)
		for _, m := range matches {
			// nginx cannot read a directory as a configuration file.
			if info, statErr := osFS.Stat(m); statErr != nil || info.IsDir() {
				r.issue(&d, m, "include is not a file")
				continue
			}
			dst = r.read(dst, m, depth+1, d.Module, d.Context, d.ParentID, &d)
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
	return parseNginxBlocks(text, file, 0, &next)
}

// parseNginxBlocks is parseNginxDirectives for text included inside block
// parent; *next is the shared block ID allocator.
func parseNginxBlocks(text, file string, parent int, next *int) ([]nginxDirective, bool) {
	var out []nginxDirective
	var words []string
	modules := []string{""}
	contexts := []string{""}
	ids := []int{parent}
	depth, start, line, tokLine, first := 0, 0, 1, 1, 1
	lastSpace, needSpace, comment, escaped, variable := true, false, false, false, false
	var quote byte
	ok := true
	statement := func(block bool) {
		id := 0
		if len(words) == 0 || words[0] == "" {
			ok = false
		} else {
			d := nginxDirective{
				Name: words[0], Args: words[1:], File: file, Line: first,
				Module: modules[depth], Context: contexts[depth], Block: block,
				ParentID: ids[depth],
			}
			if block {
				*next++
				id, d.BlockID = *next, *next
			}
			out = append(out, d)
		}
		if block {
			// An empty-name block pushes ID 0 on purpose: it fails safe,
			// so its children never inherit an enclosing site.
			ids = append(ids, id)
			module := modules[depth]
			if len(words) > 0 && (words[0] == "http" || words[0] == "stream") {
				module = words[0]
			}
			modules = append(modules, module)
			context := ""
			if len(words) > 0 {
				context = words[0]
			}
			contexts = append(contexts, context)
			depth++
		}
		words = nil
	}
	for i := 0; i < len(text); i++ {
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
				if len(words) != 0 || depth == 0 {
					ok = false
				} else {
					modules = modules[:depth]
					contexts = contexts[:depth]
					ids = ids[:depth]
					depth--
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
			words = append(words, nginxUnescape(text[start:i]))
			if c == ';' || c == '{' {
				statement(c == '{')
			}
		}
	}
	return out, ok && depth == 0 && len(words) == 0 && lastSpace && !needSpace && quote == 0 && !escaped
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
