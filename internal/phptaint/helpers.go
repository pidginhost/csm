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
	callers map[ast.Vertex][]int32 // by callee
	at      map[nodeSpan][]int32
	// own lists the calls a declaration makes to itself, repeats the ones
	// whose result it returns.
	own, repeats map[ast.Vertex][]int32
}

// indexHelpers finds the file's calls to its own functions and methods.
func (g *pathGraph) indexHelpers(all *scopeFacts) *helperIndex {
	index := &helperIndex{
		callers: map[ast.Vertex][]int32{}, at: map[nodeSpan][]int32{},
		own: map[ast.Vertex][]int32{}, repeats: map[ast.Vertex][]int32{},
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
	var nodes []ast.Vertex
	for _, call := range all.callSites {
		if !g.step() {
			return index
		}
		callees, args := g.callees(call, methods)
		span, ok := spanOf(call.node)
		if !ok {
			continue
		}
		for _, callee := range callees {
			if !g.reserve(4) {
				return index
			}
			i := int32(len(index.calls)) // #nosec G115 -- bounded by maxState
			index.calls = append(index.calls, helperCall{args: args, span: span, callee: callee})
			index.callers[callee] = append(index.callers[callee], i)
			index.at[span] = append(index.at[span], i)
			nodes = append(nodes, call.node)
		}
	}
	for i, scope := range g.tree.scopesOf(nodes) {
		index.calls[i].scope = scope
		if callee := index.calls[i].callee; callee == scope {
			index.own[callee] = append(index.own[callee], int32(i)) // #nosec G115 -- bounded by maxState
		}
	}
	return index
}

func (g *pathGraph) callees(call callSite, methods map[string]ast.Vertex) (callees, args []ast.Vertex) {
	switch n := call.node.(type) {
	case *ast.ExprFunctionCall:
		if n.EllipsisTkn == nil && !g.index.incomplete {
			return g.index.functions[g.index.functionKey(n, g.calls.resolve(n).Function)], n.Args
		}
		return nil, nil
	case *ast.ExprMethodCall:
		if n.EllipsisTkn == nil {
			args = n.Args
		}
	case *ast.ExprNullsafeMethodCall:
		if n.EllipsisTkn == nil {
			args = n.Args
		}
	case *ast.ExprStaticCall:
		if n.EllipsisTkn != nil || !g.canRun(n, methods[call.name]) {
			return nil, nil
		}
		args = n.Args
	}
	if method := methods[call.name]; method != nil {
		return []ast.Vertex{method}, args
	}
	return nil, nil
}

// canRun reports whether the class a static call names has the method: its
// own, or one of a class it extends in this file. Traits lend their methods
// to classes that are not known here.
func (g *pathGraph) canRun(call *ast.ExprStaticCall, method ast.Vertex) bool {
	if method == nil || g.index.incomplete {
		return false
	}
	owner := g.tree.parent[method]
	if _, trait := owner.(*ast.StmtTrait); trait {
		return true
	}
	var from []ast.Vertex
	switch keyword := calleeName(call.Class); keyword {
	case "self", "static", "parent":
		return true
	default:
		if names := g.index.contexts[call]; names != nil {
			from = g.index.classNames[names.className(call.Class)]
		}
	}
	found := false
	for _, class := range from {
		g.eachClass(class, func(c *classDef) []string {
			if c == g.index.classes[owner] {
				found = true
			}
			if found {
				return nil
			}
			return c.parents
		}, g.index.classNames)
	}
	return found
}
