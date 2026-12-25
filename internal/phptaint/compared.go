package phptaint

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
	"github.com/VKCOM/php-parser/pkg/visitor"
	"github.com/VKCOM/php-parser/pkg/visitor/traverser"
)

// A conversion or handler can change the variable before PHP reads it.
// Even a warning printed during interpolation can invoke an output handler.
func runsUnseenCode(src []byte) bool {
	src = bytes.ToLower(src)
	for _, name := range []string{"__tostring", "set_error_handler", "ob_start", "register_tick_function", "pcntl_signal"} {
		if bytes.Contains(src, []byte(name)) {
			return true
		}
	}
	return false
}

// A handler registered indirectly need not spell its name in the source.
// Where the file defines callbacks, only trust ordinary local bindings.
// A plain copy after == also needs a scalar source: a stringable object
// compares as text but the copy retains its properties.
func (p *filePaths) checkComparisons(src []byte, all *scopeFacts) {
	reads := p.calls.compared
	if len(reads) == 0 {
		return
	}
	// Each of these can give a reference a name absent from the tree.
	// calls[""] is a call through a computed name.
	if all.precisionLoss["variable-variable"] || all.calls[""] || runsUnseenCode(src) {
		clear(reads)
		return
	}
	v := &sharedVisitor{}
	traverser.NewTraverser(v).Traverse(p.root)
	// On PHP 7 a file object can yield a different line on each conversion.
	// Check actual names, including imports and quoted callbacks.
	if v.fileObject || all.calls["openfile"] || all.calls["newinstance"] || all.calls["newinstanceargs"] || p.createsUnknownClass(v) {
		clear(reads)
		return
	}
	for _, call := range all.callSites {
		if mayExtractReferences(call) {
			v.nodes = append(v.nodes, call.node)
		}
	}
	var pending []ast.Vertex
	// Keep source order: resolving a shadowed name spends the name budget.
	for _, read := range all.varNodes {
		if _, candidate := reads[read]; candidate {
			pending = append(pending, read)
		}
	}
	scopes := p.tree.scopesOf(append(pending, v.nodes...))
	shared := make(map[varKey]bool)
	uncertain := make(map[ast.Vertex]bool)
	// Anonymous class spans include constructor arguments, which PHP evaluates
	// in the caller. Resolve outer classes first so nested arguments share it.
	callers := make(map[ast.Vertex]ast.Vertex)
	for _, decl := range p.tree.ordered {
		if class, ok := decl.node.(*ast.StmtClass); ok && len(class.Args) != 0 {
			scope := p.tree.parent[class]
			if outer, nested := callers[scope]; nested {
				scope = outer
			}
			callers[class] = scope
		}
	}
	if len(callers) != 0 {
		// The caller's definition list omits writes inside those arguments.
		for key := range p.definitions().variables {
			if scope, ok := callers[key.scope]; ok {
				shared[varKey{scope, key.name}] = true
			}
		}
	}
	for i, node := range v.nodes {
		scope := scopes[len(pending)+i]
		if capture, ok := node.(*ast.ExprClosureUse); ok {
			scope, node = p.tree.parent[scope], capture.Var
		}
		if caller, ok := callers[scope]; ok {
			scope = caller
		}
		switch node.(type) {
		case *ast.ExprNew, *ast.ExprFunctionCall:
			uncertain[scope] = true
			continue
		}
		shared[varKey{scope, assignedVarName(node)}] = true
	}

	// Many reads can share the same definitions. Check each binding once.
	known := make(map[varKey]comparisonBinding)
	for i, node := range pending {
		read := node.(*ast.ExprVariable)
		key := varKey{scopes[i], varName(read.Name)}
		// Any code can change a global.
		if key.scope == nil || uncertain[key.scope] {
			delete(reads, read)
			continue
		}
		b, ok := known[key]
		if !ok {
			b = p.comparisonBinding(key)
			known[key] = b
		}
		reads[read] = !shared[key] && b.local && (reads[read] || b.scalar)
	}
}

// PHP can compile a callback into a direct call to extract in the caller's
// scope, even when the callback name is a constant expression.
func mayExtractReferences(call callSite) bool {
	fn, ok := call.node.(*ast.ExprFunctionCall)
	if !ok {
		return false
	}
	name := strings.TrimPrefix(call.name, `namespace\`)
	if precisionLossMarkers[name] != "dynamic-call" {
		return name == "extract"
	}
	args, certain := boundArg(fn.Args, 0, "callback")
	if !certain {
		return true
	}
	text, exact := literalText(args[0])
	return !exact || foldName(lastSegment(text)) == "extract"
}

// createsUnknownClass reports whether the file creates an object of a class it
// names but does not plainly declare. The name can be an alias of a file
// object. PHP declares a plain top-level class before any code runs, so no
// alias made by this file can take its name. ReflectionFunction leads to other
// objects through its methods, so it counts against the scope that creates it.
func (p *filePaths) createsUnknownClass(v *sharedVisitor) bool {
	if len(v.created) == 0 {
		return false
	}
	index := p.definitions()
	plain := func(node ast.Vertex) bool {
		class := index.classes[node]
		return class != nil && len(class.parents) == 0 && len(class.methods) == 0
	}
	known := make(map[string]bool)
	var declare func(stmts []ast.Vertex) bool
	declare = func(stmts []ast.Vertex) bool {
		for _, stmt := range stmts {
			switch s := stmt.(type) {
			case *ast.StmtNamespace:
				if !declare(s.Stmts) {
					return false
				}
			case *ast.StmtFunction:
				if len(s.AttrGroups) != 0 {
					return false
				}
			case *ast.StmtClass:
				if len(s.AttrGroups) != 0 {
					return false
				}
				name := index.classes[stmt].name
				known[name] = plain(stmt) && len(index.classNames[name]) == 1
			}
		}
		return true
	}
	// PHP 7 treats #[ through the end of the line as a comment, so what follows
	// an attribute may not exist there.
	if !declare(index.top) {
		clear(known)
	}
	for _, n := range v.created {
		if plain(n.Class) {
			continue
		}
		names := index.contexts[n]
		if names == nil {
			return true
		}
		switch class := names.className(n.Class); {
		case class == "reflectionfunction":
			v.nodes = append(v.nodes, n)
		case !known[class]:
			return true
		}
	}
	return false
}

// A callee can accept a variable by reference without any indication at
// the call site. A captured reference belongs to the enclosing scope.
type sharedVisitor struct {
	visitor.Null
	nodes      []ast.Vertex
	created    []*ast.ExprNew
	fileObject bool
}

func (v *sharedVisitor) NameNamePart(n *ast.NamePart) {
	switch foldName(string(n.Value)) {
	case "splfileobject", "spltempfileobject":
		v.fileObject = true
	}
}

func (v *sharedVisitor) ScalarString(n *ast.ScalarString) {
	text, _ := literalText(n)
	switch foldName(lastSegment(text)) {
	case "splfileobject", "spltempfileobject", "openfile", "newinstance", "newinstanceargs":
		v.fileObject = true
	}
}

func (v *sharedVisitor) Argument(n *ast.Argument) {
	v.share(n.Expr)
}

func (v *sharedVisitor) ExprArrayItem(n *ast.ExprArrayItem) {
	if n.AmpersandTkn != nil {
		v.share(n.Val)
	}
}

func (v *sharedVisitor) share(expr ast.Vertex) {
	for {
		brackets, ok := expr.(*ast.ExprBrackets)
		if !ok {
			break
		}
		expr = brackets.Expr
	}
	if _, ok := expr.(*ast.ExprVariable); ok {
		v.nodes = append(v.nodes, expr)
	}
}

// An anonymous class has a visible body. A computed class can be a file object.
func (v *sharedVisitor) ExprNew(n *ast.ExprNew) {
	_, anonymous := n.Class.(*ast.StmtClass)
	if _, form := nameOf(n.Class); form == nameNone && !anonymous {
		v.nodes = append(v.nodes, n)
		return
	}
	v.created = append(v.created, n)
}

func (v *sharedVisitor) Parameter(n *ast.Parameter) {
	if n.AmpersandTkn != nil {
		v.nodes = append(v.nodes, n.Var)
	}
}

func (v *sharedVisitor) ExprClosureUse(n *ast.ExprClosureUse) {
	if n.AmpersandTkn != nil {
		v.nodes = append(v.nodes, n)
	}
}

func (v *sharedVisitor) StmtStaticVar(n *ast.StmtStaticVar) {
	v.nodes = append(v.nodes, n.Var)
}

type comparisonBinding struct{ local, scalar bool }

func (p *filePaths) comparisonBinding(key varKey) comparisonBinding {
	index := p.definitions()
	if index.incomplete {
		return comparisonBinding{}
	}
	defs := index.variables[key]
	for _, id := range defs {
		def := index.definitions[id]
		_, assign := def.node.(*ast.ExprAssign)
		_, plain := def.target.(*ast.ExprVariable)
		if !assign || !plain || def.kind != defineAssign {
			return comparisonBinding{}
		}
	}
	return comparisonBinding{
		local:  true,
		scalar: len(defs) == 1 && p.scalarFetch(index.definitions[defs[0]].expr),
	}
}

func (p *filePaths) scalarFetch(expr ast.Vertex) bool {
	call, ok := expr.(*ast.ExprFunctionCall)
	if !ok {
		return false
	}
	name := calleeName(p.calls.resolve(call).Function)
	return (name == "curl_exec" || name == "file_get_contents") && !p.index.shadowed(call, name)
}

// StmtIf marks reads whose value the condition just fixed:
//
//	if ($type == 'date' || $type == 'base64') { $code .= "f('$type');"; }
//
// Only one assignment built from strings and variables may follow the test.
// A false entry is a loose copy pending the whole-file check above.
func (v *factVisitor) StmtIf(n *ast.StmtIf) {
	if !v.f.count() || v.excluded(n) {
		return
	}
	value, appendText := soleAssignedText(n.Stmt)
	if value == nil {
		return
	}
	name, strict := comparedVariable(n.Cond)
	switch name {
	case "", "GLOBALS", "_GET", "_POST", "_COOKIE", "_REQUEST", "_FILES", "_SERVER", "_ENV", "_SESSION":
		return
	}
	var reads []*ast.ExprVariable
	todo := []ast.Vertex{value}
	for len(todo) > 0 {
		node := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		switch e := node.(type) {
		case *ast.ScalarString, *ast.ScalarLnumber, *ast.ScalarEncapsedStringPart:
		case *ast.ScalarEncapsed:
			appendText = true
			todo = append(todo, e.Parts...)
		case *ast.ScalarEncapsedStringBrackets:
			todo = append(todo, e.Var)
		case *ast.ExprBrackets:
			todo = append(todo, e.Expr)
		case *ast.ExprBinaryConcat:
			appendText = true
			todo = append(todo, e.Left, e.Right)
		case *ast.ExprVariable:
			switch varName(e.Name) {
			case "":
				return
			case name:
				reads = append(reads, e)
			}
		default:
			return
		}
	}
	for _, read := range reads {
		if v.f.compared == nil {
			v.f.compared = map[*ast.ExprVariable]bool{}
		}
		v.f.compared[read] = strict || appendText
	}
}

// soleAssignedText returns the right side of a branch that is one assignment
// to a plain variable, or nil. The boolean distinguishes .= from =.
func soleAssignedText(branch ast.Vertex) (ast.Vertex, bool) {
	if list, ok := branch.(*ast.StmtStmtList); ok {
		if len(list.Stmts) != 1 {
			return nil, false
		}
		branch = list.Stmts[0]
	}
	stmt, ok := branch.(*ast.StmtExpression)
	if !ok {
		return nil, false
	}
	var target, value ast.Vertex
	switch a := stmt.Expr.(type) {
	case *ast.ExprAssign:
		target, value = a.Var, a.Expr
	case *ast.ExprAssignConcat:
		target, value = a.Var, a.Expr
	}
	// PHP can evaluate a computed target name before reading the RHS.
	if variable, ok := target.(*ast.ExprVariable); !ok || varName(variable.Name) == "" {
		return nil, false
	}
	_, concat := stmt.Expr.(*ast.ExprAssignConcat)
	return value, concat
}

// PHP compares two numeric strings by value, even if the spelling differs.
var numericText = regexp.MustCompile(`^[\t-\r ]*[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?[\t-\r ]*$`)

// comparedVariable names the one variable that every way of passing cond
// compares equal to quoted text, and whether every comparison is strict.
func comparedVariable(cond ast.Vertex) (string, bool) {
	name := ""
	strict := true
	todo := []ast.Vertex{cond}
	for len(todo) > 0 {
		node := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		var left, right ast.Vertex
		switch e := node.(type) {
		case *ast.ExprBrackets:
			todo = append(todo, e.Expr)
			continue
		case *ast.ExprBinaryBooleanOr:
			todo = append(todo, e.Left, e.Right)
			continue
		case *ast.ExprBinaryLogicalOr:
			todo = append(todo, e.Left, e.Right)
			continue
		case *ast.ExprBinaryEqual:
			strict = false
			left, right = e.Left, e.Right
		case *ast.ExprBinaryIdentical:
			left, right = e.Left, e.Right
		default:
			return "", false
		}
		if _, quoted := left.(*ast.ScalarString); quoted {
			left, right = right, left
		}
		variable, ok := left.(*ast.ExprVariable)
		if _, quoted := right.(*ast.ScalarString); !ok || !quoted {
			return "", false
		}
		if _, loose := node.(*ast.ExprBinaryEqual); loose {
			if text, exact := literalText(right); !exact || numericText.MatchString(text) {
				return "", false
			}
		}
		read := varName(variable.Name)
		if read == "" || (name != "" && read != name) {
			return "", false
		}
		name = read
	}
	return name, strict
}
