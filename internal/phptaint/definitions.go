package phptaint

import (
	"sort"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
	"github.com/VKCOM/php-parser/pkg/visitor"
	"github.com/VKCOM/php-parser/pkg/visitor/traverser"
)

// definitionKind says how a statement gives its target a value.
type definitionKind uint8

const (
	defineAssign definitionKind = iota
	defineConcat
	defineReference
	defineForeach
	defineForeachReference
	defineArrayReferences
	defineListReferences
	defineBinding // establishes a variable with unknown contents
)

// definition is one place that gives a variable a value. scope is the
// declaration whose variables it touches, nil for the top level.
type definition struct {
	kind         definitionKind
	node         ast.Vertex
	target, expr ast.Vertex
	scope        ast.Vertex
}

type varKey struct {
	scope ast.Vertex
	name  string
}

// constantDef is one value of a constant. scope is the class it belongs to,
// which self:: in the value refers to, or the scope of a define() call.
type constantDef struct {
	node  ast.Vertex
	expr  ast.Vertex
	scope ast.Vertex
}

// classDef is what constant lookup needs from one class-like declaration.
type classDef struct {
	name    string   // key in classNames, empty for an anonymous class
	parent  string   // the class it extends
	parents []string // that class and the interfaces, which also pass on constants
	methods []string // parent class and traits that supply methods
	consts  map[string][]constantDef
}

// nameContext is the namespace and the imports a name is read under.
type nameContext struct {
	joiner    *nameJoiner
	namespace string
	consts    map[string]importName // alias to full name, both as constantKey writes them
	names     map[string]importName // class or namespace alias to full name, lowercase
}

// Imports take effect at the use statement. A deferred read must see only
// imports already in effect when PHP compiled it.
type importName struct {
	full  string
	start int
}

func (i importName) visible(n ast.Vertex) bool {
	return i.full != "" && n.GetPosition().StartPos >= i.start
}

// maxJoinedNameBytes bounds the text of all names built from a namespace or an
// import. One long prefix can be shared by every name in the file, which the
// file's size does not bound.
const maxJoinedNameBytes = 16 << 20

// nameJoiner builds qualified names until that budget is spent.
type nameJoiner struct{ left int }

func (j *nameJoiner) charge(size int) bool {
	if j.left < size {
		j.left = -1
		return false
	}
	j.left -= size
	return true
}

func (j *nameJoiner) join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	size := len(prefix) + 1 + len(name)
	if !j.charge(size) {
		return ""
	}
	return prefix + `\` + name
}

func (j *nameJoiner) exhausted() bool { return j.left < 0 }

// definitionIndex is what one file defines, by the key a read looks it up
// with.
type definitionIndex struct {
	top         []ast.Vertex
	runs        map[ast.Vertex][]ast.Vertex          // what $x = a; $x .= b; ... joins, by the first statement
	appended    map[ast.Vertex]ast.Vertex            // the appends of the runs, to that first statement
	reads       map[ast.Vertex]*ast.ExprAssignConcat // read to its enclosing append
	selfRead    map[ast.Vertex]bool                  // append right sides that read the target
	joiner      *nameJoiner
	incomplete  bool // a declaration or import could not be indexed
	definitions []definition
	variables   map[varKey][]int32
	elementRefs map[varKey]bool
	constants   map[string][]constantDef
	classes     map[ast.Vertex]*classDef
	classNames  map[string][]ast.Vertex
	// subclasses maps a class name to the classes that extend it.
	subclasses map[string][]ast.Vertex
	traitUsers map[string][]ast.Vertex
	functions  map[string][]ast.Vertex
	// contexts holds the name context of constant reads, modeled calls and
	// calls that can reach a function or method of this file.
	contexts map[ast.Vertex]*nameContext
}

// definitionVisitor fills a definitionIndex in one pass over the whole file.
// Keep it separate from factVisitor so files without an undecided fetch
// or a constant in a write or include path can skip the pass.
type definitionVisitor struct {
	visitor.Null
	index   *definitionIndex
	names   *nameContext
	calls   resolvedCallIndex
	defines []constantDefine
	// declared holds the bare names of the file's functions and methods.
	declared map[string]bool
	appends  []appendScope
}

// A nested declaration hides an outer append only until that declaration ends.
type appendScope struct {
	nodeSpan
	append *ast.ExprAssignConcat
	name   string
}

// constantDefine is a define() call waiting for its scope.
type constantDefine struct {
	name string
	def  constantDef
}

func newNameContext(joiner *nameJoiner, namespace string) *nameContext {
	return &nameContext{joiner: joiner, namespace: namespace, consts: map[string]importName{}, names: map[string]importName{}}
}

func indexDefinitions(root ast.Vertex, tree declTree, calls resolvedCallIndex) *definitionIndex {
	declared := map[string]bool{}
	for _, d := range tree.ordered {
		switch n := d.node.(type) {
		case *ast.StmtFunction:
			declared[calleeName(n.Name)] = true
		case *ast.StmtClassMethod:
			declared[calleeName(n.Name)] = true
		}
	}
	index := &definitionIndex{
		joiner:      &nameJoiner{left: maxJoinedNameBytes},
		variables:   map[varKey][]int32{},
		elementRefs: map[varKey]bool{},
		constants:   map[string][]constantDef{},
		classes:     map[ast.Vertex]*classDef{},
		classNames:  map[string][]ast.Vertex{},
		subclasses:  map[string][]ast.Vertex{},
		traitUsers:  map[string][]ast.Vertex{},
		functions:   map[string][]ast.Vertex{},
		contexts:    map[ast.Vertex]*nameContext{},
		runs:        map[ast.Vertex][]ast.Vertex{},
		appended:    map[ast.Vertex]ast.Vertex{},
		reads:       map[ast.Vertex]*ast.ExprAssignConcat{},
		selfRead:    map[ast.Vertex]bool{},
	}
	if file, ok := root.(*ast.Root); ok {
		index.top = file.Stmts
	}
	v := &definitionVisitor{index: index, names: newNameContext(index.joiner, ""), calls: calls, declared: declared}
	traverser.NewTraverser(v).Traverse(root)

	nodes := make([]ast.Vertex, 0, len(index.definitions)+len(v.defines))
	for _, d := range index.definitions {
		nodes = append(nodes, d.node)
	}
	for _, d := range v.defines {
		nodes = append(nodes, d.def.node)
	}
	scopes := tree.scopesOf(nodes)
	for i := range index.definitions {
		d := &index.definitions[i]
		d.scope = scopes[i]
		names := targetNames(d.target)
		if name := d.elementReference(); name != "" {
			index.elementRefs[varKey{d.scope, name}] = true
		}
		if d.kind == defineAssign {
			if refs := referencedTargets(d.expr); len(refs) > 0 {
				d.kind = defineArrayReferences
				delete(index.runs, d.node)
				names = append(names, refs...)
			} else if len(referencedTargets(d.target)) > 0 {
				d.kind = defineListReferences
			}
		}
		if d.kind == defineReference || d.kind == defineForeachReference || d.kind == defineListReferences {
			names = append(names, targetNames(d.expr)...)
		}
		for _, name := range names {
			key := varKey{d.scope, name}
			index.variables[key] = append(index.variables[key], int32(i)) // #nosec G115 -- bounded by MaxSourceBytes
		}
	}
	for i, d := range v.defines {
		if index.shadowed(d.def.node, "define") {
			continue
		}
		d.def.scope = scopes[len(index.definitions)+i]
		index.constants[d.name] = append(index.constants[d.name], d.def)
	}
	index.incomplete = index.joiner.exhausted()
	return index
}

// scopesOf returns the innermost declaration each node starts in, nil for the
// top level, in one sweep over both lists.
func (t declTree) scopesOf(nodes []ast.Vertex) []ast.Vertex {
	order := make([]int, len(nodes))
	starts := make([]int, len(nodes))
	for i, n := range nodes {
		span, _ := spanOf(n)
		order[i], starts[i] = i, span.start
	}
	sort.SliceStable(order, func(i, j int) bool { return starts[order[i]] < starts[order[j]] })
	out := make([]ast.Vertex, len(nodes))
	var open []declarationSpan
	next := 0
	for _, i := range order {
		for next < len(t.ordered) && t.ordered[next].start <= starts[i] {
			for len(open) > 0 && open[len(open)-1].end <= t.ordered[next].start {
				open = open[:len(open)-1]
			}
			open = append(open, t.ordered[next])
			next++
		}
		for len(open) > 0 && open[len(open)-1].end <= starts[i] {
			open = open[:len(open)-1]
		}
		if len(open) > 0 {
			out[i] = open[len(open)-1].node
		}
	}
	return out
}

func arrayItems(n ast.Vertex) []ast.Vertex {
	switch v := n.(type) {
	case *ast.ExprArray:
		return v.Items
	case *ast.ExprList:
		return v.Items
	}
	return nil
}

// An explicit reference inside an array also writes in the reverse
// direction. Index the other endpoint so a read there schedules the write.
func referencedTargets(root ast.Vertex) []string {
	if arrayItems(root) == nil {
		return nil
	}
	var names []string
	work := []ast.Vertex{root}
	for len(work) > 0 {
		items := arrayItems(work[len(work)-1])
		work = work[:len(work)-1]
		for _, n := range items {
			item, ok := n.(*ast.ExprArrayItem)
			if !ok {
				continue
			}
			if item.AmpersandTkn != nil {
				names = append(names, targetNames(item.Val)...)
			} else if arrayItems(item.Val) != nil {
				work = append(work, item.Val)
			}
		}
	}
	return names
}

// targetNames lists the variables an assignment target writes to or into.
// A property target has none: properties are not followed.
func targetNames(target ast.Vertex) []string {
	var names []string
	work := []ast.Vertex{target}
	for len(work) > 0 {
		n := work[len(work)-1]
		work = work[:len(work)-1]
		switch v := n.(type) {
		case *ast.ExprVariable:
			if name := varName(v.Name); name != "" {
				names = append(names, name)
			}
		case *ast.ExprArrayDimFetch:
			work = append(work, v.Var)
		case *ast.ExprList:
			work = append(work, itemValues(v.Items)...)
		case *ast.ExprArray:
			work = append(work, itemValues(v.Items)...)
		}
	}
	return names
}

func itemValues(items []ast.Vertex) []ast.Vertex {
	out := make([]ast.Vertex, 0, len(items))
	for _, n := range items {
		if item, ok := n.(*ast.ExprArrayItem); ok && item.Val != nil {
			out = append(out, item.Val)
		}
	}
	return out
}

func (v *definitionVisitor) define(kind definitionKind, node, target, expr ast.Vertex) {
	v.index.definitions = append(v.index.definitions, definition{kind: kind, node: node, target: target, expr: expr})
}

func (v *definitionVisitor) ExprAssign(n *ast.ExprAssign) { v.define(defineAssign, n, n.Var, n.Expr) }

func (v *definitionVisitor) ExprAssignCoalesce(n *ast.ExprAssignCoalesce) {
	v.define(defineAssign, n, n.Var, n.Expr)
}

func (v *definitionVisitor) ExprAssignConcat(n *ast.ExprAssignConcat) {
	v.define(defineConcat, n, n.Var, n.Expr)
	if target, ok := n.Var.(*ast.ExprVariable); ok && v.index.appended[n] != nil {
		if span, ok := spanOf(n.Expr); ok {
			v.trimAppends(span.start)
			v.appends = append(v.appends, appendScope{span, n, varName(target.Name)})
		}
	}
}

func (v *definitionVisitor) trimAppends(start int) {
	for len(v.appends) > 0 && start >= v.appends[len(v.appends)-1].end {
		v.appends = v.appends[:len(v.appends)-1]
	}
}

func (v *definitionVisitor) hideAppend(n ast.Vertex) {
	if span, ok := spanOf(n); ok {
		v.trimAppends(span.start)
		if len(v.appends) > 0 {
			v.appends = append(v.appends, appendScope{nodeSpan: span})
		}
	}
}

func (v *definitionVisitor) appendRead(n, name ast.Vertex) {
	if len(v.appends) == 0 {
		return
	}
	read, ok := spanOf(n)
	if !ok {
		return
	}
	v.trimAppends(read.start)
	if len(v.appends) == 0 {
		return
	}
	current := v.appends[len(v.appends)-1]
	if current.append != nil && read.start >= current.start && read.end <= current.end && varName(name) == current.name {
		v.index.reads[n] = current.append
		v.index.selfRead[current.append.Expr] = true
	}
}

func (v *definitionVisitor) ExprVariable(n *ast.ExprVariable) { v.appendRead(n, n.Name) }
func (v *definitionVisitor) ScalarEncapsedStringVar(n *ast.ScalarEncapsedStringVar) {
	v.appendRead(n, n.Name)
}

func (v *definitionVisitor) ExprAssignReference(n *ast.ExprAssignReference) {
	v.define(defineReference, n, n.Var, n.Expr)
}

func (v *definitionVisitor) StmtStaticVar(n *ast.StmtStaticVar) {
	if n.Expr != nil {
		v.define(defineAssign, n, n.Var, n.Expr)
	}
}

func (v *definitionVisitor) StmtForeach(n *ast.StmtForeach) {
	if n.Key != nil {
		v.define(defineBinding, n, n.Key, nil)
	}
	kind := defineForeach
	if n.AmpersandTkn != nil {
		kind = defineForeachReference
	}
	v.define(kind, n, n.Var, n.Expr)
}

// PHP folds ASCII letters only. Unicode case conversion also merges
// distinct identifiers containing invalid UTF-8 bytes.
func foldName(s string) string {
	for i := 0; i < len(s); i++ {
		if lowerASCII(s[i]) != s[i] {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				b[j] = lowerASCII(b[j])
			}
			return string(b)
		}
	}
	return s
}

func (v *definitionVisitor) StmtNamespace(n *ast.StmtNamespace) {
	v.findRuns(n.Stmts, true)
	name, _ := nameOf(n.Name)
	v.names = newNameContext(v.index.joiner, foldName(name))
}

func (v *definitionVisitor) StmtUse(n *ast.StmtUseList) { v.imports(n.Type, nil, n.Uses) }

func (v *definitionVisitor) StmtGroupUse(n *ast.StmtGroupUseList) {
	v.imports(n.Type, n.Prefix, n.Uses)
}

func (v *definitionVisitor) imports(listType, prefix ast.Vertex, uses []ast.Vertex) {
	base, _ := nameOf(prefix)
	for _, node := range uses {
		use, ok := node.(*ast.StmtUse)
		if !ok {
			continue
		}
		name, _ := nameOf(use.Use)
		if name == "" {
			continue
		}
		name = v.index.joiner.join(base, name)
		alias := name[strings.LastIndex(name, `\`)+1:]
		if id, isID := use.Alias.(*ast.Identifier); isID {
			alias = string(id.Value)
		}
		kind := use.Type
		if kind == nil {
			kind = listType
		}
		switch calleeName(kind) {
		case "":
			v.names.names[foldName(alias)] = importName{foldName(name), use.GetPosition().StartPos}
		case "const":
			v.names.consts[alias] = importName{constantKey(name), use.GetPosition().StartPos}
		}
	}
}

func (v *definitionVisitor) StmtConstList(n *ast.StmtConstList) {
	for _, node := range n.Consts {
		if c, ok := node.(*ast.StmtConstant); ok {
			key := v.names.qualify(identifierText(c.Name))
			v.index.constants[key] = append(v.index.constants[key], constantDef{node: c, expr: c.Expr})
		}
	}
}

// findRuns finds statements that directly follow each other and build one
// text: $x = 'a'; $x .= 'b'; $x .= 'c'; The first one can be an append as well
// where statements run only once, in a body.
func (v *definitionVisitor) findRuns(stmts []ast.Vertex, body bool) {
	var first ast.Vertex
	var name string
	var parts []ast.Vertex
	for _, n := range stmts {
		var expr ast.Vertex
		if stmt, ok := n.(*ast.StmtExpression); ok {
			expr = stmt.Expr
		}
		switch e := expr.(type) {
		case *ast.ExprAssign:
			first, name, parts = nil, "", nil
			if target, ok := e.Var.(*ast.ExprVariable); ok {
				first, name, parts = e, varName(target.Name), []ast.Vertex{e.Expr}
			}
			continue
		case *ast.ExprAssignConcat:
			target, ok := e.Var.(*ast.ExprVariable)
			if ok && body && (name == "" || varName(target.Name) != name) {
				first, name, parts = e, varName(target.Name), nil
			}
			if ok && name != "" && varName(target.Name) == name {
				parts = append(parts, e.Expr)
				v.index.runs[first] = parts
				v.index.appended[e] = first
				continue
			}
		}
		first, name, parts = nil, "", nil
	}
}

func (v *definitionVisitor) Root(n *ast.Root)                 { v.findRuns(n.Stmts, true) }
func (v *definitionVisitor) StmtStmtList(n *ast.StmtStmtList) { v.findRuns(n.Stmts, false) }
func (v *definitionVisitor) StmtCase(n *ast.StmtCase)         { v.findRuns(n.Stmts, false) }
func (v *definitionVisitor) StmtDefault(n *ast.StmtDefault)   { v.findRuns(n.Stmts, false) }
func (v *definitionVisitor) StmtTry(n *ast.StmtTry)           { v.findRuns(n.Stmts, false) }
func (v *definitionVisitor) StmtFinally(n *ast.StmtFinally)   { v.findRuns(n.Stmts, false) }

func (v *definitionVisitor) StmtCatch(n *ast.StmtCatch) {
	if n.Var != nil {
		v.define(defineBinding, n, n.Var, nil)
	}
	v.findRuns(n.Stmts, false)
}

func (v *definitionVisitor) StmtGlobal(n *ast.StmtGlobal) {
	for _, variable := range n.Vars {
		v.define(defineBinding, n, variable, nil)
	}
}

func (v *definitionVisitor) ExprClosure(n *ast.ExprClosure) {
	v.hideAppend(n)
	for _, param := range n.Params {
		if p, ok := param.(*ast.Parameter); ok {
			v.define(defineBinding, p, p.Var, nil)
		}
	}
	for _, use := range n.Uses {
		if u, ok := use.(*ast.ExprClosureUse); ok {
			v.define(defineBinding, u, u.Var, nil)
		}
	}
	v.findRuns(n.Stmts, true)
}

func (v *definitionVisitor) ExprArrowFunction(n *ast.ExprArrowFunction) {
	v.hideAppend(n)
	for _, param := range n.Params {
		if p, ok := param.(*ast.Parameter); ok {
			v.define(defineBinding, p, p.Var, nil)
		}
	}
}

func (v *definitionVisitor) StmtClassMethod(n *ast.StmtClassMethod) {
	v.findRuns(methodStmts(n.Stmt), true)
}

// run returns the parts of the run a statement starts. Appends only do so if
// nothing else can have set the variable before.
func (g *pathGraph) run(first ast.Vertex, scope *frame) []ast.Vertex {
	parts := g.index.runs[first]
	if _, ok := first.(*ast.ExprAssignConcat); ok && !g.setsFirst(first, scope) {
		return nil
	}
	return parts
}

// setsFirst reports whether nothing before an append sets its variable.
func (g *pathGraph) setsFirst(node ast.Vertex, scope *frame) bool {
	concat, ok := node.(*ast.ExprAssignConcat)
	if !ok {
		return false
	}
	target, ok := concat.Var.(*ast.ExprVariable)
	if !ok || !g.chargeName(target.Name) {
		return false
	}
	name := varName(target.Name)
	defs := g.index.variables[varKey{scope.decl, name}]
	_, param := g.parametersOf(scope.decl)[name]
	return !param && len(defs) > 0 && g.index.definitions[defs[0]].node == node
}

func (v *definitionVisitor) StmtFunction(n *ast.StmtFunction) {
	v.findRuns(n.Stmts, true)
	name := v.names.qualify(foldName(identifierText(n.Name)))
	v.index.functions[name] = append(v.index.functions[name], n)
}

// Only an unqualified call looks in its own namespace before trying the
// global builtin. Imported and fully qualified calls already name a target.
func (index *definitionIndex) shadowed(n ast.Vertex, name string) bool {
	if names := index.contexts[n]; names != nil {
		key := names.qualify(name)
		return key == "" || len(index.functions[key]) > 0
	}
	return len(index.functions[name]) > 0
}

func lastSegment(name string) string { return name[strings.LastIndex(name, `\`)+1:] }

func (v *definitionVisitor) Parameter(n *ast.Parameter) {
	if n.Type != nil {
		v.index.contexts[n.Type] = v.names
	}
}

func (v *definitionVisitor) ExprNew(n *ast.ExprNew) {
	v.index.contexts[n] = v.names
}

func (v *definitionVisitor) ExprStaticCall(n *ast.ExprStaticCall) {
	if v.declared[calleeName(n.Call)] {
		v.index.contexts[n] = v.names
	}
}

func (v *definitionVisitor) ExprFunctionCall(n *ast.ExprFunctionCall) {
	call := v.calls.resolve(n)
	name := calleeName(call.Function)
	if written, form := nameOf(call.Function); form != nameFull && v.declared[foldName(lastSegment(written))] {
		v.index.contexts[n] = v.names
	}
	if name != "define" && name != "getallheaders" && name != "apache_request_headers" && pathTransforms[name] == "" {
		return
	}
	if _, plain := call.Function.(*ast.Name); plain {
		v.index.contexts[n] = v.names
	}
	if name != "define" {
		return
	}
	names, certain := boundArg(call.Args, 0, "constant_name")
	values, bound := boundArg(call.Args, 1, "value")
	if !certain || !bound {
		return
	}
	if name, ok := literalText(names[0]); ok {
		v.defines = append(v.defines, constantDefine{constantKey(name), constantDef{node: n, expr: values[0]}})
	}
}

func (v *definitionVisitor) ExprConstFetch(n *ast.ExprConstFetch) { v.index.contexts[n] = v.names }

func (v *definitionVisitor) ExprClassConstFetch(n *ast.ExprClassConstFetch) {
	v.index.contexts[n] = v.names
}

func (v *definitionVisitor) StmtClass(n *ast.StmtClass) {
	v.hideAppend(n)
	v.class(n, n.Name, append([]ast.Vertex{n.Extends}, n.Implements...), n.Stmts)
	class := v.index.classes[n]
	class.parent = v.names.className(n.Extends)
	if class.parent != "" {
		class.methods = append(class.methods, class.parent)
	}
}

func (v *definitionVisitor) StmtInterface(n *ast.StmtInterface) {
	v.class(n, n.Name, n.Extends, n.Stmts)
}

func (v *definitionVisitor) StmtTrait(n *ast.StmtTrait) { v.class(n, n.Name, nil, n.Stmts) }

func (v *definitionVisitor) StmtEnum(n *ast.StmtEnum) { v.class(n, n.Name, n.Implements, n.Stmts) }

func (v *definitionVisitor) class(node, name ast.Vertex, parents, stmts []ast.Vertex) {
	class := &classDef{consts: map[string][]constantDef{}}
	for _, parent := range parents {
		if key := v.names.className(parent); key != "" {
			class.parents = append(class.parents, key)
			v.index.subclasses[key] = append(v.index.subclasses[key], node)
		}
	}
	for _, stmt := range stmts {
		if use, ok := stmt.(*ast.StmtTraitUse); ok {
			for _, trait := range use.Traits {
				if name := v.names.className(trait); name != "" {
					class.methods = append(class.methods, name)
					v.index.traitUsers[name] = append(v.index.traitUsers[name], node)
				}
			}
			continue
		}
		list, ok := stmt.(*ast.StmtClassConstList)
		if !ok {
			continue
		}
		for _, item := range list.Consts {
			if c, isConst := item.(*ast.StmtConstant); isConst {
				member := identifierText(c.Name)
				class.consts[member] = append(class.consts[member], constantDef{node: c, expr: c.Expr, scope: node})
			}
		}
	}
	v.index.classes[node] = class
	if text := identifierText(name); text != "" {
		key := foldName(v.names.qualify(text))
		class.name = key
		v.index.classNames[key] = append(v.index.classNames[key], node)
	}
}

// nameForm says how a name was written, which decides where it is looked up.
type nameForm uint8

const (
	nameNone nameForm = iota
	nameUnqualified
	nameQualified
	nameFull
	nameRelative
)

// nameOf returns a name as written, without a leading separator.
func nameOf(n ast.Vertex) (string, nameForm) {
	switch v := n.(type) {
	case *ast.Name:
		if len(v.Parts) == 1 {
			return namePartsText(v.Parts), nameUnqualified
		}
		return namePartsText(v.Parts), nameQualified
	case *ast.NameFullyQualified:
		return namePartsText(v.Parts), nameFull
	case *ast.NameRelative:
		return namePartsText(v.Parts), nameRelative
	case *ast.Identifier:
		return string(v.Value), nameUnqualified
	}
	return "", nameNone
}

func namePartsText(parts []ast.Vertex) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if part, ok := p.(*ast.NamePart); ok {
			out = append(out, string(part.Value))
		}
	}
	return strings.Join(out, `\`)
}

func identifierText(n ast.Vertex) string {
	text, _ := nameOf(n)
	return text
}

func (c *nameContext) qualify(name string) string { return c.joiner.join(c.namespace, name) }

// constantKey folds the namespace of a constant, which PHP matches in any
// case, and keeps the constant's own name, which it does not.
func constantKey(name string) string {
	cut := strings.LastIndex(name, `\`) + 1
	return foldName(name[:cut]) + name[cut:]
}

// expand resolves a qualified name through its first part's import.
func (c *nameContext) expand(n ast.Vertex, name string) string {
	first, rest, _ := strings.Cut(name, `\`)
	if alias := c.names[foldName(first)]; alias.visible(n) {
		return c.joiner.join(alias.full, rest)
	}
	return c.qualify(name)
}

// constantKeys returns a single binding, or both candidates when a bare
// name in a namespace has no definition here. A failed expansion must
// never select the global fallback or match another failed expansion.
func (index *definitionIndex) constantKeys(read *ast.ExprConstFetch) []string {
	c := index.contexts[read]
	n := read.Const
	name, form := nameOf(n)
	if form == nameFull {
		return []string{constantKey(name)}
	}
	if index.incomplete {
		return nil
	}
	switch form {
	case nameUnqualified:
		if alias := c.consts[name]; alias.visible(n) {
			if !c.joiner.charge(len(alias.full)) {
				return nil
			}
			return []string{alias.full}
		}
		if c.namespace == "" {
			return []string{name}
		}
		local := c.qualify(name)
		switch {
		case local == "":
			return nil
		case len(index.constants[local]) != 0:
			return []string{local}
		case len(index.constants[name]) != 0:
			return []string{name}
		}
		return []string{local, name}
	case nameQualified:
		name = c.expand(n, name)
	case nameRelative:
		name = c.qualify(name)
	default:
		return nil
	}
	if name == "" {
		return nil
	}
	return []string{constantKey(name)}
}

// functionKey resolves the function a call names to its key in functions.
// call is the node contexts knows and target the function under its imported
// name, if it has one.
func (index *definitionIndex) functionKey(call, target ast.Vertex) string {
	name, form := nameOf(target)
	if form == nameFull {
		return foldName(name)
	}
	c := index.contexts[call]
	if c == nil {
		return ""
	}
	switch form {
	case nameUnqualified:
		if local := foldName(c.qualify(name)); local == "" || len(index.functions[local]) > 0 {
			return local
		}
		return foldName(name)
	case nameQualified:
		return foldName(c.expand(call, name))
	case nameRelative:
		return foldName(c.qualify(name))
	}
	return ""
}

// className resolves a class name to the lowercase key classNames uses.
func (c *nameContext) className(n ast.Vertex) string {
	name, form := nameOf(n)
	switch form {
	case nameUnqualified:
		if alias := c.names[foldName(name)]; alias.visible(n) {
			if !c.joiner.charge(len(alias.full)) {
				return ""
			}
			return alias.full
		}
		return foldName(c.qualify(name))
	case nameQualified:
		return foldName(c.expand(n, name))
	case nameFull:
		return foldName(name)
	case nameRelative:
		return foldName(c.qualify(name))
	}
	return ""
}

// literalText is the exact value of a plain quoted string.
func literalText(n ast.Vertex) (string, bool) {
	for {
		brackets, ok := n.(*ast.ExprBrackets)
		if !ok {
			break
		}
		n = brackets.Expr
	}
	s, ok := n.(*ast.ScalarString)
	if !ok {
		return "", false
	}
	text, quote := quoted(s.Value)
	if quote == 0 {
		return string(text), false
	}
	text, exact := unescape(text, quote)
	return string(text), exact
}
