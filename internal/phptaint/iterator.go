package phptaint

import (
	"slices"

	"github.com/VKCOM/php-parser/pkg/ast"
)

type iteratorCall struct {
	call           callSite
	usesProperties bool
}

// PHP invokes IteratorAggregate::getIterator instead of enumerating public
// properties. Use the same unique-method rule as functionSummaries and
// require a known receiver before introducing an implicit call.
func (p *filePaths) iterators(f *scopeFacts) map[*ast.StmtForeach]iteratorCall {
	if len(f.loops) == 0 {
		return nil
	}
	var method *ast.StmtClassMethod
	for _, m := range f.methods {
		if calleeName(m.Name) == "getiterator" {
			if method != nil {
				return nil
			}
			method = m
		}
	}
	if method == nil {
		return nil
	}
	owner, ok := p.tree.parent[method].(*ast.StmtClass)
	if !ok || len(owner.Implements) == 0 {
		return nil
	}
	index := p.definitions()
	if !slices.Contains(index.classes[owner].parents, "iteratoraggregate") {
		return nil
	}
	usesProperties := collectScope(method.Stmt).vars["this"]
	nodes := make([]ast.Vertex, len(f.loops))
	for i, loop := range f.loops {
		nodes[i] = loop
	}
	scopes := p.tree.scopesOf(nodes)
	out := map[*ast.StmtForeach]iteratorCall{}
	// One initializer can feed many loops. Resolve its name once, even
	// when it has a long namespace or many enclosing parentheses.
	known := map[ast.Vertex]bool{}
	constructsOwner := func(n ast.Vertex) bool {
		if match, ok := known[n]; ok {
			return match
		}
		match := false
		if created, ok := unparenthesized(n).(*ast.ExprNew); ok {
			classes := index.classNames[index.contexts[created].className(created.Class)]
			match = created.Class == owner || len(classes) == 1 && classes[0] == owner
		}
		known[n] = match
		return match
	}
	matches := func(expr, scope ast.Vertex) bool {
		v, ok := unparenthesized(expr).(*ast.ExprVariable)
		if !ok {
			return constructsOwner(expr)
		}
		name := varName(v.Name)
		if name == "this" {
			return p.tree.parent[scope] == owner
		}
		defs := index.variables[varKey{scope, name}]
		if name == "" || len(defs) != 1 {
			return false
		}
		d := index.definitions[defs[0]]
		_, plain := d.target.(*ast.ExprVariable)
		return plain && d.kind == defineAssign && constructsOwner(d.expr)
	}
	for i, loop := range f.loops {
		if !matches(loop.Expr, scopes[i]) {
			continue
		}
		call := &ast.ExprMethodCall{Position: loop.Expr.GetPosition(), Var: loop.Expr}
		out[loop] = iteratorCall{callSite{name: "getiterator", node: call}, usesProperties}
	}
	return out
}

func unparenthesized(n ast.Vertex) ast.Vertex {
	for {
		b, ok := n.(*ast.ExprBrackets)
		if !ok {
			return n
		}
		n = b.Expr
	}
}
