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
	consts  map[string][]constantDef
}

// nameContext is the namespace and the imports a name is read under.
type nameContext struct {
	joiner    *nameJoiner
	namespace string
	consts    map[string]string // alias to full name, both as constantKey writes them
	names     map[string]string // class or namespace alias to full name, lowercase
}

// maxJoinedNameBytes bounds the text of all names built from a namespace or an
// import. One long prefix can be shared by every name in the file, which the
// file's size does not bound.
const maxJoinedNameBytes = 16 << 20

// nameJoiner builds qualified names until that budget is spent.
type nameJoiner struct{ left int }

func (j *nameJoiner) join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	size := len(prefix) + 1 + len(name)
	if j.left < size {
		j.left = -1
		return ""
	}
	j.left -= size
	return prefix + `\` + name
}

func (j *nameJoiner) exhausted() bool { return j.left < 0 }

// definitionIndex is what one file defines, by the key a read looks it up
// with.
type definitionIndex struct {
	joiner      *nameJoiner
	definitions []definition
	variables   map[varKey][]int32
	constants   map[string][]constantDef
	classes     map[ast.Vertex]*classDef
	classNames  map[string][]ast.Vertex
	// subclasses maps a class name to the classes that extend it.
	subclasses map[string][]ast.Vertex
	// contexts holds the name context of every constant read.
	contexts map[ast.Vertex]*nameContext
}

// definitionVisitor fills a definitionIndex in one pass over the whole file.
// It is separate from factVisitor because only a file with an undecided fetch
// path needs it.
type definitionVisitor struct {
	visitor.Null
	index   *definitionIndex
	names   *nameContext
	calls   resolvedCallIndex
	defines []constantDefine
}

// constantDefine is a define() call waiting for its scope.
type constantDefine struct {
	name string
	def  constantDef
}

func newNameContext(joiner *nameJoiner, namespace string) *nameContext {
	return &nameContext{joiner: joiner, namespace: namespace, consts: map[string]string{}, names: map[string]string{}}
}

func indexDefinitions(root ast.Vertex, tree declTree, calls resolvedCallIndex) *definitionIndex {
	index := &definitionIndex{
		joiner:     &nameJoiner{left: maxJoinedNameBytes},
		variables:  map[varKey][]int32{},
		constants:  map[string][]constantDef{},
		classes:    map[ast.Vertex]*classDef{},
		classNames: map[string][]ast.Vertex{},
		subclasses: map[string][]ast.Vertex{},
		contexts:   map[ast.Vertex]*nameContext{},
	}
	v := &definitionVisitor{index: index, names: newNameContext(index.joiner, ""), calls: calls}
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
		if d.kind == defineReference || d.kind == defineForeachReference {
			names = append(names, targetNames(d.expr)...)
		}
		for _, name := range names {
			key := varKey{d.scope, name}
			index.variables[key] = append(index.variables[key], int32(i)) // #nosec G115 -- bounded by MaxSourceBytes
		}
	}
	for i, d := range v.defines {
		d.def.scope = scopes[len(index.definitions)+i]
		index.constants[d.name] = append(index.constants[d.name], d.def)
	}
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
	kind := defineForeach
	if n.AmpersandTkn != nil {
		kind = defineForeachReference
	}
	v.define(kind, n, n.Var, n.Expr)
}

func (v *definitionVisitor) StmtNamespace(n *ast.StmtNamespace) {
	name, _ := nameOf(n.Name)
	v.names = newNameContext(v.index.joiner, strings.ToLower(name))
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
			v.names.names[strings.ToLower(alias)] = strings.ToLower(name)
		case "const":
			v.names.consts[alias] = constantKey(name)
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

func (v *definitionVisitor) ExprFunctionCall(n *ast.ExprFunctionCall) {
	call := v.calls.resolve(n)
	if calleeName(call.Function) != "define" {
		return
	}
	names, certain := boundArg(call.Args, 0, "constant_name")
	values, _ := boundArg(call.Args, 1, "value")
	if !certain || len(values) == 0 {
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
	v.class(n, n.Name, append([]ast.Vertex{n.Extends}, n.Implements...), n.Stmts)
	v.index.classes[n].parent = v.names.className(n.Extends)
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
		key := strings.ToLower(v.names.qualify(text))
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
	return strings.ToLower(name[:cut]) + name[cut:]
}

// expand resolves a qualified name through its first part's import.
func (c *nameContext) expand(name string) string {
	first, rest, _ := strings.Cut(name, `\`)
	if full, ok := c.names[strings.ToLower(first)]; ok {
		return c.joiner.join(full, rest)
	}
	return c.qualify(name)
}

// constantKeys lists where a constant read is looked up, in order.
func (c *nameContext) constantKeys(n ast.Vertex) []string {
	name, form := nameOf(n)
	switch form {
	case nameUnqualified:
		if full, ok := c.consts[name]; ok {
			return []string{full}
		}
		if c.namespace == "" {
			return []string{name}
		}
		return []string{c.qualify(name), name}
	case nameQualified:
		return []string{constantKey(c.expand(name))}
	case nameFull:
		return []string{constantKey(name)}
	case nameRelative:
		return []string{constantKey(c.qualify(name))}
	}
	return nil
}

// className resolves a class name to the lowercase key classNames uses.
func (c *nameContext) className(n ast.Vertex) string {
	name, form := nameOf(n)
	switch form {
	case nameUnqualified:
		if full, ok := c.names[strings.ToLower(name)]; ok {
			return full
		}
		return strings.ToLower(c.qualify(name))
	case nameQualified:
		return strings.ToLower(c.expand(name))
	case nameFull:
		return strings.ToLower(name)
	case nameRelative:
		return strings.ToLower(c.qualify(name))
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
	text, exact := staticText(s)
	if exact && strings.Contains(text, `\`) {
		// Single quotes escape only themselves and the backslash.
		text = strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(text)
	}
	return text, exact
}
