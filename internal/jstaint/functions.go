package jstaint

import (
	"slices"

	"github.com/tdewolff/parse/v2/js"
)

// funcInfo is a normalized view of a function expression, declaration, method or
// arrow function, or of a class, whose body is its constructor.
type funcInfo struct {
	// id orders functions as the file does.
	id        int
	params    js.Params
	body      *js.BlockStmt
	generator bool
	async     bool
	// this holds the object the function is called on. An arrow function has none
	// and uses the one around it.
	this *js.Var
	// An arrow retains the enclosing receiver. bind fixes a receiver explicitly.
	capturedThis *js.Var
	classGetter  bool
	// class is set for a class, and static then holds the class itself.
	class  *js.ClassDecl
	static *js.Var
	// result keeps the keys that the function returns when it starts on its own.
	result *js.Var
	// relevant is set for code that takes part in reading or sending keys, also
	// through functions it names; reads and installs for code that itself reads
	// a key and that installs a handler. queued serves the search for these.
	relevant, reads, sends, installs, queued bool
	// handlesKeys is reads or installs, also for a function inside this one.
	handlesKeys bool

	table *funcTable
}

// funcSet is an immutable set of functions ordered by id.
type funcSet []*funcInfo

// maxCallTargets is the size above which a set of functions is large. A call that
// can reach that many is followed into each only for a key or its event, unless
// the set is what the file assigns to one variable.
const maxCallTargets = 8

func (s funcSet) large() bool { return len(s) > maxCallTargets }

func sameFuncs(a, b funcSet) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0] || slices.Equal(a, b))
}

func mergeFuncs(a, b funcSet) funcSet {
	switch {
	case len(b) == 0 || len(a) == len(b) && &a[0] == &b[0]:
		return a
	case len(a) == 0:
		return b
	case a.large() || b.large():
		return a[0].table.join(a, b)
	}
	return unionFuncs(a, b)
}

func unionFuncs(a, b funcSet) funcSet {
	if containsFuncs(a, b) {
		return a
	}
	if containsFuncs(b, a) {
		return b
	}
	out := slices.Concat(a, b)
	slices.SortFunc(out, func(x, y *funcInfo) int { return x.id - y.id })
	return slices.Clip(slices.Compact(out))
}

// funcPair names two sets by the storage they have.
type funcPair struct {
	a, b       **funcInfo
	lenA, lenB int
}

type funcUnion struct{ a, b, out funcSet }

// join is unionFuncs for large sets, which meet over and over. Equal results
// share their storage.
func (t *funcTable) join(a, b funcSet) funcSet {
	if t.refs > maxKept {
		return nil
	}
	key := funcPair{&a[0], &b[0], len(a), len(b)}
	known, ok := t.unions[key]
	if !ok {
		*t.work += len(a) + len(b)
		// The sets stay with the result, so their addresses are not used again.
		known = funcUnion{a, b, unionFuncs(a, b)}
		var hash uint64
		for _, fn := range known.out {
			hash = (hash ^ uint64(fn.id)) * 0x100000001b3 // #nosec G115 -- a hash
		}
		same := false
		for _, other := range t.large[hash] {
			if slices.Equal(other, known.out) {
				known.out, same = other, true
				break
			}
		}
		if !same {
			t.large[hash] = append(t.large[hash], known.out)
			t.refs += len(known.out)
		}
		// The cache keeps each pair live even if the answer is shared.
		t.refs += min(len(a), maxCallTargets) + min(len(b), maxCallTargets)
		t.unions[key] = known
	}
	return known.out
}

// listed reports whether a large set is all that the file assigns to a variable.
func (t *funcTable) listed(fns funcSet) bool { return t.lists[&fns[0]] == len(fns) }

// containsFuncs reports whether every function in b is in a.
func containsFuncs(a, b funcSet) bool {
	for _, fn := range b {
		for len(a) != 0 && a[0].id < fn.id {
			a = a[1:]
		}
		if len(a) == 0 || a[0] != fn {
			return false
		}
	}
	return true
}

// funcTable is what the text of a file says about its functions.
type funcTable struct {
	nodes map[js.INode]*funcInfo
	// vars and props list by name the functions assigned to a variable, and to a
	// property of any object, anywhere in the file.
	vars  map[*js.Var]funcSet
	props map[string]funcSet
	// unions and large keep the joins of large sets, and work counts what they
	// cost.
	unions map[funcPair]funcUnion
	// lists holds the large sets in vars by their first entry.
	lists map[**funcInfo]int
	large map[uint64][]funcSet
	work  *int
	refs  int
	// this maps each use of this to the variable that holds it. At the top level
	// there is none.
	this map[*js.LiteralExpr]*js.Var
	// supers maps each use of super to the class around it.
	supers map[*js.LiteralExpr]*funcInfo
	async  bool
}

func collectFunctions(ast *js.AST) *funcTable {
	c := &funcCollector{t: &funcTable{
		nodes:  map[js.INode]*funcInfo{},
		vars:   map[*js.Var]funcSet{},
		props:  map[string]funcSet{},
		unions: map[funcPair]funcUnion{},
		lists:  map[**funcInfo]int{},
		large:  map[uint64][]funcSet{},
		work:   new(int),
		this:   map[*js.LiteralExpr]*js.Var{},
		supers: map[*js.LiteralExpr]*funcInfo{},
	}}
	js.Walk(c, ast)
	for _, bind := range c.vars {
		bind()
	}
	normalizeFuncs(c.t.vars)
	for _, fns := range c.t.vars {
		if fns.large() {
			c.t.lists[&fns[0]] = len(fns)
		}
	}
	for _, bind := range c.props {
		bind()
	}
	normalizeFuncs(c.t.props)
	c.t.markRelevant(ast)
	return c.t
}

type funcCollector struct {
	t     *funcTable
	this  []*js.Var
	class []*funcInfo
	// vars and props bind names once every function is known, in this order.
	vars, props []func()
}

func (c *funcCollector) add(node js.INode, params js.Params, body *js.BlockStmt, generator, async bool) *funcInfo {
	fn := &funcInfo{id: len(c.t.nodes), params: params, body: body, generator: generator, async: async, table: c.t, result: &js.Var{Data: []byte("result"), Decl: js.VariableDecl}}
	c.t.nodes[node] = fn
	c.t.async = c.t.async || async
	return fn
}

func newThis() *js.Var { return &js.Var{Data: []byte("this"), Decl: js.ArgumentDecl} }

func (c *funcCollector) Enter(n js.INode) js.IVisitor {
	if walkComputedClassName(c, n) {
		return c
	}
	switch e := n.(type) {
	case *js.FuncDecl:
		fn := c.add(e, e.Params, &e.Body, e.Generator, e.Async)
		fn.this = newThis()
		if e.Name != nil {
			c.bindVar(e.Name, e)
		}
		c.this = append(c.this, fn.this)
	case *js.MethodDecl:
		fn := c.add(e, e.Params, &e.Body, e.Generator, e.Async)
		fn.this = newThis()
		c.this = append(c.this, fn.this)
	case *js.ArrowFunc:
		c.add(e, e.Params, &e.Body, false, e.Async)
	case *js.ClassDecl:
		c.addClass(e)
		return nil
	case *js.LiteralExpr:
		switch {
		case e.TokenType == js.ThisToken && len(c.this) != 0:
			c.t.this[e] = c.this[len(c.this)-1]
		case e.TokenType == js.SuperToken && len(c.class) != 0:
			c.t.supers[e] = c.class[len(c.class)-1]
		}
	case *js.VarDecl:
		for i := range e.List {
			if target, ok := e.List[i].Binding.(*js.Var); ok {
				c.bindVar(target, e.List[i].Default)
			}
		}
	case *js.BinaryExpr:
		if e.Op != js.EqToken {
			break
		}
		if target, ok := e.X.(*js.Var); ok {
			c.bindVar(target, e.Y)
		} else if name, _, ok := memberAccess(e.X); ok {
			c.bindProp(name, e.Y)
		}
	case *js.Property:
		if name, ok := propertyName(e.Name); ok {
			c.bindProp(name, e.Value)
		}
	}
	return c
}

func (c *funcCollector) Exit(n js.INode) {
	switch n.(type) {
	case *js.FuncDecl, *js.MethodDecl:
		c.this = c.this[:len(c.this)-1]
	}
}

// addClass records a class as the function that constructs it, and its members
// as properties.
func (c *funcCollector) addClass(e *js.ClassDecl) {
	class := c.add(e, js.Params{}, nil, false, false)
	class.class, class.this, class.static = e, newThis(), newThis()
	if e.Name != nil {
		c.bindVar(e.Name, e)
	}
	js.Walk(c, e.Extends)
	c.class = append(c.class, class)
	walkWith := func(this *js.Var, n js.INode) {
		c.this = append(c.this, this)
		js.Walk(c, n)
		c.this = c.this[:len(c.this)-1]
	}
	for i := range e.List {
		item := &e.List[i]
		switch {
		case item.StaticBlock != nil:
			walkWith(class.static, item.StaticBlock)
		case item.Method != nil && isConstructor(item.Method):
			class.params, class.body = item.Method.Params, &item.Method.Body
			walkWith(class.this, &item.Method.Params)
			walkWith(class.this, &item.Method.Body)
		case item.Method != nil:
			js.Walk(c, item.Method)
			c.t.nodes[item.Method].classGetter = item.Method.Get
			if name, ok := className(&item.Method.Name); ok {
				c.bindProp(name, item.Method)
			}
		default:
			js.Walk(c, item.Name.Computed)
			this := class.this
			if item.Static {
				this = class.static
			}
			walkWith(this, item.Init)
			if name, ok := className(&item.Name); ok {
				c.bindProp(name, item.Init)
			}
		}
	}
	c.class = c.class[:len(c.class)-1]
}

func isConstructor(m *js.MethodDecl) bool {
	name, ok := className(&m.Name)
	return ok && name == "constructor" && !m.Static && !m.Get && !m.Set && !m.Name.IsComputed()
}

func className(name *js.ClassElementName) (string, bool) {
	if name.Private != nil {
		return string(name.Private.Data), true
	}
	return propertyName(&name.PropertyName)
}

func propertyName(name *js.PropertyName) (string, bool) {
	if name == nil {
		return "", false
	}
	if name.IsComputed() {
		return staticStringOrIdent(ungroupExpr(name.Computed))
	}
	return staticStringOrIdent(&name.Literal)
}

// bindVar and bindProp record that a variable or property is given the functions
// expr denotes. The binding is made once every function is known.
func (c *funcCollector) bindVar(v *js.Var, expr js.IExpr) {
	if node := functionLiteral(expr); node != nil {
		cv := canonicalVar(v)
		c.vars = append(c.vars, func() { c.t.vars[cv] = append(c.t.vars[cv], c.t.nodes[node]) })
	}
}

func (c *funcCollector) bindProp(name string, expr js.IExpr) {
	if expr != nil {
		c.props = append(c.props, func() {
			if fns := c.t.resolve(expr); len(fns) != 0 {
				// A variable can represent thousands of functions. Share that
				// list across properties and repeated writes of the same value.
				prev := c.t.props[name]
				switch {
				case len(prev) == 0 && fns.large():
					c.t.props[name] = fns
				case sameFuncs(prev, fns):
				case c.t.refs <= maxKept:
					c.t.props[name] = append(prev, fns...)
					c.t.refs += len(fns)
				}
			}
		})
	}
}

func normalizeFuncs[K comparable](sets map[K]funcSet) {
	for key, fns := range sets {
		if fns.large() && fns[0].table.listed(fns) {
			// A property sharing a variable's list is already normalized.
			continue
		}
		slices.SortFunc(fns, func(x, y *funcInfo) int { return x.id - y.id })
		sets[key] = slices.Clip(slices.Compact(fns))
	}
}

// functionLiteral returns the function or class written out in expr, also when
// bind is called on it.
func functionLiteral(expr js.IExpr) js.INode {
	for {
		switch e := ungroupExpr(expr).(type) {
		case *js.FuncDecl, *js.ArrowFunc, *js.MethodDecl, *js.ClassDecl:
			return e
		case *js.CallExpr:
			name, base, ok := memberAccess(e.X)
			if !ok || name != "bind" {
				return nil
			}
			expr = base
		default:
			return nil
		}
	}
}

// resolve returns the functions expr denotes: one written out, or a variable
// that functions are assigned to.
func (t *funcTable) resolve(expr js.IExpr) funcSet {
	if node := functionLiteral(expr); node != nil {
		return funcSet{t.nodes[node]}
	}
	switch e := ungroupExpr(expr).(type) {
	case *js.Var:
		return t.vars[canonicalVar(e)]
	case *js.CallExpr:
		if name, base, ok := memberAccess(e.X); ok && name == "bind" {
			return t.resolve(base)
		}
	}
	return nil
}
