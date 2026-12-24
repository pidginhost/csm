package checks

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/pidginhost/csm/internal/nginxconf"
)

type nginxDirective = nginxconf.Directive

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
	directives, ok := nginxconf.ParseBlocks(string(data), path, inc, &r.nextID, r.tokens)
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
	return nginxconf.ParseBlocks(text, file, nil, &next, nil)
}
