package phptaint

import "github.com/VKCOM/php-parser/pkg/ast"

// sentValue is an argument that a call to send() hands to a paused generator.
type sentValue struct{ call, value ast.Vertex }

func (v *factVisitor) send(call, method ast.Vertex, args []ast.Vertex) {
	if calleeName(method) != "send" || v.excluded(call) {
		return
	}
	for _, arg := range args {
		if !v.f.count() {
			return
		}
		if a, ok := arg.(*ast.Argument); ok && a.Expr != nil {
			v.f.sends = append(v.f.sends, sentValue{call, a.Expr})
		}
	}
}

// senders collects the scopes that call send(). Which generator receives the
// value is not tracked, so it reaches every yield in the file. executed holds
// the fetch grades that are proven for the body a call is in.
func (p *filePaths) senders(all *scopeFacts, executed fetchGrades) []*scopeFacts {
	if len(all.sends) == 0 || len(all.yields) == 0 {
		return nil
	}
	calls := make([]ast.Vertex, len(all.sends))
	for i, s := range all.sends {
		calls[i] = s.call
	}
	var out []*scopeFacts
	seen := map[ast.Vertex]bool{}
	for _, scope := range p.tree.scopesOf(calls) {
		if seen[scope] {
			continue
		}
		seen[scope] = true
		exclude := p.tree.exclusionFor(scope)
		var facts *scopeFacts
		switch d := scope.(type) {
		case nil:
			facts = collectTopLevel(p.root, &exclude)
		case *ast.StmtFunction:
			facts = collectOwnStmts(d.Stmts, &exclude)
		case *ast.StmtClassMethod:
			facts = collectOwnStmts(methodStmts(d.Stmt), &exclude)
		case *ast.ExprClosure:
			facts = collectOwnStmts(d.Stmts, &exclude)
		case *ast.ExprArrowFunction:
			facts = collectOwnStmts(arrowFunctionBody(d), &exclude)
		default:
			continue
		}
		facts = p.calls.apply(facts)
		facts.fetches = executed
		out = append(out, facts)
	}
	return out
}
