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
	calls   []helperCall
	callers map[ast.Vertex][]int32    // by callee
	targets map[ast.Vertex]ast.Vertex // call or declaration to its first matching declaration
	// own lists the calls a declaration makes to itself, repeats the ones
	// whose result it returns.
	own, repeats map[ast.Vertex][]int32
}

// indexHelpers finds the file's calls to its own functions and methods.
func (g *pathGraph) indexHelpers(all *scopeFacts) *helperIndex {
	index := &helperIndex{
		callers: map[ast.Vertex][]int32{}, targets: map[ast.Vertex]ast.Vertex{},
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
	}
	if method == nil {
		return nil, nil
	}
	for {
		b, ok := receiver.(*ast.ExprBrackets)
		if !ok {
			break
		}
		receiver = b.Expr
	}
	switch obj := receiver.(type) {
	case *ast.ExprVariable:
		if !g.variableReceiver(scope, varName(obj.Name), method) {
			return nil, nil
		}
	case *ast.ExprNew:
		if !g.canRun(scope, obj, obj.Class, method) {
			return nil, nil
		}
	}
	return []ast.Vertex{method}, args
}

// A unique method name is enough for an unknown object, but not when
// the receiver is known to belong to an unrelated class.
func (g *pathGraph) variableReceiver(scope ast.Vertex, name string, method ast.Vertex) bool {
	if name == "this" {
		return g.canRun(scope, nil, nil, method)
	}
	defs := g.index.variables[varKey{scope, name}]
	p, param := g.parametersOf(scope)[name]
	if param && len(defs) == 0 && !p.variadic && p.hint != nil {
		if !g.chargeName(p.hint) {
			return false
		}
		if _, form := nameOf(p.hint); form != nameNone {
			switch calleeName(p.hint) {
			case "object", "mixed":
				return true
			}
			return g.canRun(scope, p.hint, p.hint, method)
		}
	}
	if !param && len(defs) == 1 {
		d := g.index.definitions[defs[0]]
		if _, plain := d.target.(*ast.ExprVariable); plain && d.kind == defineAssign {
			if obj, ok := d.expr.(*ast.ExprNew); ok {
				return g.canRun(scope, obj, obj.Class, method)
			}
		}
	}
	return true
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
	late := call == nil || keyword == "static" || call == name // $this, late static binding or a type hint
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
