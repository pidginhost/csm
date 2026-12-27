package phptaint

import (
	"bytes"
	"regexp"
	"strconv"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// var_export with a true second argument returns PHP code that only builds the
// value again, and a number or a bool has no text of its own. Remote content
// written like that cannot run where it stands directly in code. Everything
// around it has to be known too: a quote or a comment opened before it, or a
// call that receives it, makes the same text run. So the whole code is compared
// with the few forms below, and any other code keeps its taint.
//
// Only running the code becomes harmless. What the code returns is still remote
// content: the assignments of the taint pass are not changed, and a file
// written like this passes the value on to the include that reads it.

// inertBody matches code that can only return a value. A zero byte stands for
// an exported value or a number. A bare parenthesis is not accepted, because
// text or a value before it would be the name of a function to call. A value
// ends before the next begins, so the two cannot join to another word.
const inertBody = `\s*(?:defined\s*\(\s*'[^'\\\x00]*'\s*\)\s*(?:or|\|\|)\s*(?:die|exit)\s*(?:\(\s*\)\s*)?;\s*)?` +
	`(?:return\s)?` +
	`(?:` + inertSeparator + `*` + inertValue + `(?:[\s\]),]|=>))*` +
	inertSeparator + `*(?:` + inertValue + `\s*)?` +
	`(?:;\s*(?:\?>\s*)?|\?>\s*)$`

const (
	inertSeparator = `(?:[\s\[\]),]|=>|array\s*\()`
	inertValue     = `(?:\x00|'[^'\\\x00]*'|\d+)`
)

var (
	inertCode = regexp.MustCompile(`(?i)^` + inertBody)
	inertFile = regexp.MustCompile(`(?i)^<\?php\s` + inertBody)

	// An exported object calls the static method __set_state of its class, or
	// __callStatic, with its properties. Bytes can name any class.
	exportRunsMethod = regexp.MustCompile(`(?i)unserialize|deserialize|yaml_parse|msgpack|__set_state|__callstatic`)
	// These can change what a write puts in the file.
	writeIsFiltered = regexp.MustCompile(`(?i)php:|stream_(?:wrapper|filter|register)`)
)

var scalarFunctions = map[string]bool{"intval": true, "floatval": true, "doubleval": true, "boolval": true}

// indexExports finds the writes of inert code and the includes of the same
// path. Each such path gets the name of a variable that holds the value: the
// write stores in it and the include reads it.
func (p *filePaths) indexExports(src []byte, all *scopeFacts) {
	p.exportRuns = exportRunsMethod.Match(src)
	if len(all.fileWrites) == 0 || p.calls.declared["file_put_contents"] || writeIsFiltered.Match(src) {
		return
	}
	names := map[string]string{}
	saved := map[ast.Vertex]string{}
	for _, w := range all.fileWrites {
		if !w.replaces || !p.isInert(inertFile, w.data[0]) {
			continue
		}
		// Without a key the include that reads the file cannot be found.
		key, err := p.pathExprKey(w.to)
		if err != nil || key == "" {
			continue
		}
		if names[key] == "" {
			// No variable of the file can have this name.
			names[key] = "include()" + strconv.Itoa(len(names))
		}
		saved[w.data[0]] = names[key]
	}
	if len(saved) == 0 {
		return
	}
	for _, s := range all.sinks {
		if !includeSink(s.kind) {
			continue
		}
		if key, err := p.pathExprKey(s.expr); err == nil && names[key] != "" {
			saved[s.expr] = names[key]
		}
	}
	all.saved, p.calls.saved = saved, saved
}

// isInert reports whether code, joined from literals and exported values in one
// expression, has the given form.
func (p *filePaths) isInert(form *regexp.Regexp, code ast.Vertex) bool {
	var text []byte
	work := []ast.Vertex{code}
	for len(work) > 0 {
		n := unparenthesized(work[len(work)-1])
		work = work[:len(work)-1]
		switch n := n.(type) {
		case *ast.ExprBinaryConcat:
			work = append(work, n.Right, n.Left)
		case *ast.ScalarString:
			part, exact := literalText(n)
			if !exact || bytes.IndexByte([]byte(part), 0) >= 0 {
				return false
			}
			text = append(text, part...)
		default:
			if !p.exportsValue(n) {
				return false
			}
			text = append(text, 0)
		}
	}
	return form.Match(text)
}

// exportsValue reports whether the text of n is a number, a bool or the code of
// a value.
func (p *filePaths) exportsValue(n ast.Vertex) bool {
	switch n := n.(type) {
	case *ast.ExprCastInt, *ast.ExprCastDouble, *ast.ExprCastBool:
		return true
	case *ast.ExprFunctionCall:
		name := calleeName(p.calls.resolve(n).Function)
		if p.calls.declared[name] {
			return false
		}
		return scalarFunctions[name] || name == "var_export" && !p.exportRuns && returnsExport(n.Args)
	}
	return false
}

// returnsExport reports whether the arguments of var_export are one value and
// the word true.
func returnsExport(args []ast.Vertex) bool {
	if len(args) != 2 {
		return false
	}
	for _, node := range args {
		if arg, ok := node.(*ast.Argument); !ok || arg.Name != nil || arg.VariadicTkn != nil {
			return false
		}
	}
	constant, ok := unparenthesized(args[1].(*ast.Argument).Expr).(*ast.ExprConstFetch)
	return ok && calleeName(constant.Const) == "true"
}
