package phptaint

import "github.com/VKCOM/php-parser/pkg/ast"

// helperCall is a call that can run a function or method of this file. A call
// that can reach several declarations is listed once for each.
type helperCall struct {
	args          []ast.Vertex
	span          nodeSpan
	scope, callee ast.Vertex
}

type helperIndex struct {
	namedKeys map[ast.Vertex]*ast.ScalarString // same array key in every frame of a named argument
	calls     []helperCall
	callers   map[ast.Vertex][]int32    // by callee
	targets   map[ast.Vertex]ast.Vertex // call or declaration to its first matching declaration
	// own lists the calls a declaration makes to itself, repeats the ones
	// whose result it returns.
	own, repeats map[ast.Vertex][]int32
}

// indexHelpers finds the file's calls to its own functions and methods.
func (g *pathGraph) indexHelpers(all *scopeFacts) *helperIndex {
	index := &helperIndex{
		namedKeys: map[ast.Vertex]*ast.ScalarString{},
		callers:   map[ast.Vertex][]int32{}, targets: map[ast.Vertex]ast.Vertex{},
		own: map[ast.Vertex][]int32{}, repeats: map[ast.Vertex][]int32{},
	}
	if !g.reserve(len(all.methods) + len(all.callSites)*2) {
		return index
	}
	methods := make(map[string]ast.Vertex, len(all.methods))
	for _, m := range all.methods {
		// Which of two methods with one name runs is not known.
		name := calleeName(m.Name)
		if _, twice := methods[name]; twice {
			methods[name] = nil
		} else {
			methods[name] = m
		}
	}
	// These implicit calls already have a unique, checked receiver.
	if method := methods["getiterator"]; method != nil && len(all.iterators) > 0 {
		index.targets[method] = method
		for _, it := range all.iterators {
			index.targets[it.call.node] = method
		}
	}
	nodes := make([]ast.Vertex, len(all.callSites))
	for i, call := range all.callSites {
		nodes[i] = call.node
	}
	scopes := g.tree.scopesOf(nodes)
	for j, call := range all.callSites {
		if !g.step() {
			return index
		}
		scope := scopes[j]
		callees, args := g.callees(call, scope, methods)
		span, ok := spanOf(call.node)
		if !ok || len(callees) == 0 {
			continue
		}
		index.targets[call.node] = callees[0]
		for _, callee := range callees {
			if !g.reserve(5) {
				return index
			}
			index.targets[callee] = callees[0]
			i := int32(len(index.calls)) // #nosec G115 -- bounded by maxState
			index.calls = append(index.calls, helperCall{args: args, span: span, callee: callee, scope: scope})
			index.callers[callee] = append(index.callers[callee], i)
			if callee == scope {
				index.own[callee] = append(index.own[callee], i)
			}
		}
	}
	return index
}

func (g *pathGraph) callees(call callSite, scope ast.Vertex, methods map[string]ast.Vertex) (callees, args []ast.Vertex) {
	if g.index.incomplete {
		return nil, nil
	}
	method := methods[call.name]
	var receiver ast.Vertex
	switch n := call.node.(type) {
	case *ast.ExprFunctionCall:
		if n.EllipsisTkn != nil {
			return nil, nil
		}
		return g.index.functions[g.index.functionKey(n, g.calls.resolve(n).Function)], n.Args
	case *ast.ExprMethodCall:
		if n.EllipsisTkn != nil {
			return nil, nil
		}
		receiver, args = n.Var, n.Args
	case *ast.ExprNullsafeMethodCall:
		if n.EllipsisTkn != nil {
			return nil, nil
		}
		receiver, args = n.Var, n.Args
	case *ast.ExprStaticCall:
		if n.EllipsisTkn != nil || method == nil || !g.canRun(scope, n, n.Class, method) {
			return nil, nil
		}
		args = n.Args
	default:
		// A yield expression cannot invoke a method named yield.
		return nil, nil
	}
	if method == nil {
		return nil, nil
	}
	if receiver != nil && !g.matchesReceiver(scope, receiver, method) {
		return nil, nil
	}
	return []ast.Vertex{method}, args
}

// A unique method name is enough for an unknown object. Follow local
// assignments so a known, unrelated receiver cannot borrow that method.
func (g *pathGraph) matchesReceiver(scope, receiver, method ast.Vertex) bool {
	work := []ast.Vertex{receiver}
	seen := map[string]bool{}
	for len(work) > 0 && g.step() {
		expr := work[len(work)-1]
		work = work[:len(work)-1]
		switch v := expr.(type) {
		case *ast.ExprBrackets:
			work = append(work, v.Expr)
		case *ast.ExprAssign:
			work = append(work, v.Expr)
		case *ast.ExprTernary:
			first := v.IfTrue
			if first == nil {
				first = v.Cond
			}
			work = append(work, first, v.IfFalse)
		case *ast.ExprBinaryCoalesce:
			work = append(work, v.Left, v.Right)
		case *ast.ExprConstFetch:
			if !g.chargeName(v.Const) {
				return false
			}
			if calleeName(v.Const) != "null" {
				return true
			}
		case *ast.ExprNew:
			if g.canRun(scope, v, v.Class, method) {
				return true
			}
		case *ast.ExprVariable:
			if !g.chargeName(v.Name) {
				return false
			}
			name := varName(v.Name)
			if seen[name] {
				continue
			}
			if !g.grow() {
				return false
			}
			seen[name] = true
			if name == "this" {
				if g.canRun(scope, nil, nil, method) {
					return true
				}
				continue
			}
			defs := g.index.variables[varKey{scope, name}]
			if p, param := g.parametersOf(scope)[name]; param {
				if p.variadic || p.hint == nil || g.matchesHint(scope, p.hint, method) {
					return true
				}
			} else if len(defs) == 0 {
				return true
			}
			if !g.reserve(len(defs)) {
				return false
			}
			for _, i := range defs {
				if !g.step() {
					return false
				}
				d := g.index.definitions[i]
				if _, plain := d.target.(*ast.ExprVariable); !plain || d.kind != defineAssign {
					return true
				}
				work = append(work, d.expr)
			}
		default:
			return true
		}
	}
	return false
}

// A nullable type admits the same objects as its inner type. The name
// context belongs to the whole hint, including every arm of a union.
func (g *pathGraph) matchesHint(scope, hint, method ast.Vertex) bool {
	types := []ast.Vertex{hint}
	switch h := hint.(type) {
	case *ast.Nullable:
		types = []ast.Vertex{h.Expr}
	case *ast.Union:
		types = h.Types
	}
	for _, typ := range types {
		parts := []ast.Vertex{typ}
		if intersection, ok := typ.(*ast.Intersection); ok {
			parts = intersection.Types
		}
		matches := true
		for _, part := range parts {
			if !g.step() {
				return false
			}
			if !g.canRun(scope, hint, part, method) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

// A known receiver must actually have the method. Late binding also
// admits a subclass, but never a sibling with a common ancestor.
func (g *pathGraph) canRun(scope, call, name, method ast.Vertex) bool {
	if !g.chargeName(name) {
		return false
	}
	owner := g.tree.parent[method]
	var from []ast.Vertex
	keyword := calleeName(name)
	late := true // $this, late static binding or a type hint
	switch call.(type) {
	case *ast.ExprStaticCall, *ast.ExprNew:
		late = keyword == "static"
	default:
		if keyword == "object" || keyword == "mixed" {
			return true
		}
	}
	switch {
	case call == nil || keyword == "self" || keyword == "static" || keyword == "parent":
		here := g.enclosingClass(scope)
		class := g.index.classes[here]
		if class == nil {
			return false
		}
		from = []ast.Vertex{here}
		if _, trait := here.(*ast.StmtTrait); trait {
			from = g.descendants(from, g.index.traitUsers)
		}
		if keyword == "parent" {
			var parents []ast.Vertex
			for _, host := range from {
				key := g.index.classes[host].parent
				if !g.work(1 + len(key)/64) {
					return false
				}
				matches := g.index.classNames[key]
				if !g.reserve(len(matches)) {
					return false
				}
				parents = append(parents, matches...)
			}
			from = parents
		}
	case g.index.classes[name] != nil:
		from = []ast.Vertex{name}
	default:
		if names := g.index.contexts[call]; names != nil {
			if key := names.className(name); key != "" {
				from = g.index.classNames[key]
				// A subclass can be in this file even when its base is imported.
				if late && len(from) == 0 {
					from = g.index.subclasses[key]
				}
			}
		}
	}
	if late {
		from = g.descendants(from, g.index.subclasses)
	}
	for _, class := range from {
		if !g.step() {
			break
		}
		found := false
		g.eachClass(class, func(c *classDef) []string {
			if c == g.index.classes[owner] {
				found = true
			}
			if found {
				return nil
			}
			return c.methods
		}, g.index.classNames)
		if found {
			return true
		}
	}
	return false
}

// Trait methods see the consuming classes. A late-bound call can also see
// subclasses of its receiver. Follow each name once even on cyclic input.
func (g *pathGraph) descendants(from []ast.Vertex, edges map[string][]ast.Vertex) []ast.Vertex {
	if !g.work(1 + len(from)) {
		return nil
	}
	out := append([]ast.Vertex(nil), from...)
	seen := map[string]bool{}
	for j := 0; j < len(out); j++ {
		key := g.index.classes[out[j]].name
		if !g.work(1 + len(key)/64) {
			return nil
		}
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		children := edges[key]
		if !g.work(1 + len(children)) {
			return nil
		}
		out = append(out, children...)
	}
	return out
}
