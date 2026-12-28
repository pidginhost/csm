package phptaint

import (
	"bytes"
	"iter"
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
	inertFile = regexp.MustCompile(`(?i)^<\?php[ \t\r\n]` + inertBody)

	// An exported object calls the static method __set_state of its class, or
	// __callStatic, with its properties. Bytes can name any class.
	exportRunsMethod = regexp.MustCompile(`(?i)unserialize|deserialize|yaml_parse|msgpack|__set_state|__callstatic`)
	// These can change what a write puts in the file.
	writeIsFiltered = regexp.MustCompile(`(?i)php:|://filter|stream_(?:wrapper|filter|register)`)
)

var scalarFunctions = map[string]bool{"intval": true, "floatval": true, "doubleval": true, "boolval": true}

// A read is keyed by the node returning the content. Its path may itself be
// a predicate or a decoder, neither of which acts on the returned value.
// A read can also be the data of a different write, so keep the maps separate.
type exportIndex struct {
	inert         map[ast.Vertex]bool
	writes, reads map[ast.Vertex]string
	shared        map[string]bool
	prints        map[ast.Vertex]bufferPrint
}

// Decide which sinks only build data before following that data out of
// the enclosing body. A helper can return it through a reference.
func (p *filePaths) indexExports(src []byte, all *scopeFacts) {
	dynamic := all.precisionLoss["dynamic-call"] || all.calls["call_user_func"] || all.calls["call_user_func_array"]
	p.exportRuns = dynamic || exportRunsMethod.Match(src)
	var saved exportIndex
	for _, s := range all.sinks {
		if p.inertSink(s) {
			if saved.inert == nil {
				saved.inert = map[ast.Vertex]bool{}
			}
			saved.inert[s.expr] = true
		}
	}
	p.indexExportFiles(src, all, dynamic, &saved)
	all.saved, p.calls.saved = saved, saved
	all.indexExportSites()
}

func (p *filePaths) indexExportFiles(src []byte, all *scopeFacts, dynamic bool, saved *exportIndex) {
	if len(all.fileWrites) == 0 || dynamic || p.calls.declared["file_put_contents"] || writeIsFiltered.Match(src) {
		return
	}
	// The wrapper can be split over several literals or use PHP escapes.
	for _, a := range all.assigns {
		if phpStream(a.Expr) {
			return
		}
	}
	names := map[string]string{}
	saved.writes = map[ast.Vertex]string{}
	saved.reads = map[ast.Vertex]string{}
	saved.shared = map[string]bool{}
	for _, w := range all.fileWrites {
		if !w.replaces || phpStream(w.to) || !p.isInert(inertFile, w.data[0]) {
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
		saved.writes[w.data[0]] = names[key]
		if fixedFilePath(w.to) {
			saved.shared[names[key]] = true
		}
	}
	if len(saved.writes) == 0 {
		return
	}
	record := func(node, path ast.Vertex) {
		if key, err := p.pathExprKey(path); err == nil && names[key] != "" {
			saved.reads[node] = names[key]
		}
	}
	for _, s := range all.sinks {
		if includeSink(s.kind) {
			record(s.node, s.expr)
		}
	}
	for _, call := range all.callNodes {
		if !dualUse[calleeName(call.Function)] {
			continue
		}
		if path, certain := boundArg(call.Args, 0, "filename"); certain {
			record(call, path[0])
		}
	}
}

// A local variable of the same name in another body can name a different
// file. Only share paths built entirely from fixed parts across bodies.
func fixedFilePath(n ast.Vertex) bool {
	switch v := unparenthesized(n).(type) {
	case *ast.ScalarString, *ast.ExprConstFetch:
		return true
	case *ast.ScalarMagicConstant:
		name := foldName(string(v.Value))
		return name == "__dir__" || name == "__file__"
	case *ast.ExprBinaryConcat:
		// pathExprKey already bounded the depth of this tree.
		return fixedFilePath(v.Left) && fixedFilePath(v.Right)
	}
	return false
}

type exportWrite struct {
	target, previous string
	value            ast.Vertex
}

func (f *scopeFacts) indexExportSites() {
	if len(f.saved.reads) == 0 && len(f.saved.writes) == 0 {
		return
	}
	f.exportReads, f.exportWrites = nil, nil
	for _, w := range f.fileWrites {
		if name := f.saved.writes[w.data[0]]; name != "" {
			f.exportWrites = append(f.exportWrites, exportWrite{target: name, value: w.data[0]})
		}
	}
	for _, s := range f.sinks {
		if f.saved.reads[s.node] != "" {
			f.exportReads = append(f.exportReads, s.node)
		}
	}
	for _, call := range f.callNodes {
		if f.saved.reads[call] != "" {
			f.exportReads = append(f.exportReads, call)
		}
		if print, ok := f.saved.prints[call]; ok {
			values, _ := boundArg(call.Args, 0, "value")
			for _, value := range values {
				f.exportWrites = append(f.exportWrites, exportWrite{print.target, print.previous, value})
			}
		}
	}
}

func (p *filePaths) inertSink(s sinkSite) bool {
	if includeSink(s.kind) {
		return false
	}
	if s.kind == "create_function" {
		// PHP builds one string from the parameter list and body.
		call := s.node.(*ast.ExprFunctionCall)
		if len(call.Args) != 2 {
			return false
		}
		args, certain := boundArg(call.Args, 0, "args")
		if !certain {
			return false
		}
		if text, exact := literalText(args[0]); !exact || text != "" {
			return false
		}
	}
	return p.isInert(inertCode, s.expr)
}

func concatLeaves(expr ast.Vertex) iter.Seq[ast.Vertex] {
	return func(yield func(ast.Vertex) bool) {
		work := []ast.Vertex{expr}
		for len(work) > 0 {
			n := unparenthesized(work[len(work)-1])
			work = work[:len(work)-1]
			if join, ok := n.(*ast.ExprBinaryConcat); ok {
				work = append(work, join.Right, join.Left)
			} else if !yield(n) {
				return
			}
		}
	}
}

func phpStream(path ast.Vertex) bool {
	prefix := "php:"
	for n := range concatLeaves(path) {
		part, exact := literalText(n)
		if !exact {
			return false
		}
		size := min(len(part), len(prefix))
		if foldName(part[:size]) != prefix[:size] {
			return false
		}
		prefix = prefix[size:]
		if prefix == "" {
			return true
		}
	}
	return false
}

// isInert reports whether code, joined from literals and exported values in one
// expression, has the given form.
func (p *filePaths) isInert(form *regexp.Regexp, code ast.Vertex) bool {
	var text []byte
	for n := range concatLeaves(code) {
		switch n := n.(type) {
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
	return bytes.IndexByte(text, 0) >= 0 && form.Match(text)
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
		return scalarFunctions[name] || name == "var_export" && !p.exportRuns && p.returnsExport(n.Args)
	}
	return false
}

// returnsExport reports whether the arguments of var_export are one value and
// the word true.
func (p *filePaths) returnsExport(args []ast.Vertex) bool {
	if len(args) != 2 {
		return false
	}
	for _, node := range args {
		if arg, ok := node.(*ast.Argument); !ok || arg.Name != nil || arg.VariadicTkn != nil {
			return false
		}
	}
	constant, ok := unparenthesized(args[1].(*ast.Argument).Expr).(*ast.ExprConstFetch)
	if !ok || calleeName(constant.Const) != "true" {
		return false
	}
	name, form := nameOf(constant.Const)
	if form == nameFull {
		return true
	}
	// PHP honors case-sensitive constant imports even for true.
	index := p.definitions()
	return !index.incomplete && !index.contexts[constant].consts[name].visible(constant.Const)
}

// File reads and writes in different bodies meet in the same worklist as
// properties. A write alone does not read what was in the file before.
func (b *sharedBuilder) shareFiles(f *scopeFacts, reads, writes *boundVars) {
	if len(f.saved.shared) == 0 {
		return
	}
	for _, w := range f.exportWrites {
		if name := w.target; f.saved.shared[name] {
			writes.add(name, b.ref(nil, []cellKey{{kind: cellFile, name: name}}))
		}
	}
	for _, node := range f.exportReads {
		if name := f.saved.reads[node]; f.saved.shared[name] {
			reads.add(name, b.ref([]cellKey{{kind: cellFile, name: name}}, nil))
		}
	}
}

// A helper can give the exported value back through a reference instead
// of returning it. Pass only what is assigned, so one caller's input does
// not become every other caller's output.
func (b *sharedBuilder) exportOutputs(passes map[ast.Vertex][]passedArg) map[ast.Vertex]map[int]*sharedRef {
	if len(b.all.saved.reads) == 0 && len(b.all.saved.inert) == 0 {
		return nil
	}
	outputs := map[ast.Vertex]map[int]*sharedRef{}
	for _, d := range b.tree.ordered {
		decl := d.node
		if b.groups[decl] == nil {
			continue
		}
		params := b.parametersOf(decl)
		var refs bool
		for _, p := range params {
			refs = refs || p.reference
		}
		if !refs {
			continue
		}
		f := b.paths.executionFacts(decl)
		record := func(target, value ast.Vertex) {
			p := params[assignedTargetKey(target)]
			if !p.reference {
				return
			}
			if outputs[decl] == nil {
				outputs[decl] = map[int]*sharedRef{}
			}
			key := cellKey{kind: cellReference, owner: decl, index: p.index}
			outputs[decl][p.index] = b.ref([]cellKey{key}, nil)
			passes[decl] = append(passes[decl], passedArg{value, b.ref(nil, []cellKey{key})})
		}
		for _, a := range f.assigns {
			record(a.Var, a.Expr)
		}
		for _, a := range f.compounds {
			record(a.target, a.expr)
		}
	}
	return outputs
}

func (b *sharedBuilder) bindExport(out map[int]*sharedRef, decl, scope ast.Vertex, arg *ast.Argument, index int) {
	if arg.Name != nil {
		param, ok := b.parametersOf(decl)[identifierText(arg.Name)]
		if !ok {
			return
		}
		index = param.index
	}
	ref := out[index]
	if ref == nil {
		return
	}
	target := assignedTargetKey(unparenthesized(arg.Expr))
	if prop := b.all.shared[accessBase(arg.Expr)]; prop != nil {
		// The caller has no assignment node for this write. Import the
		// result under the property's read name and publish it to its cells.
		target = prop.name
		ref = &sharedRef{read: ref.read, write: prop.write}
	}
	if target != "" {
		b.globals[scope] = append(b.globals[scope], sharedVar{target, ref})
	}
}
