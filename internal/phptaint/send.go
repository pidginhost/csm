package phptaint

import (
	"context"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// sentValue is an argument that a call to send() hands to a paused generator.
type sentValue struct{ call, value ast.Vertex }

func (v *factVisitor) send(call, method ast.Vertex, args []ast.Vertex) {
	if calleeName(method) != "send" || v.excluded(call) {
		return
	}
	// Generator::send accepts one value. A call with multiple fixed
	// arguments must be a different method. Spreads can be empty.
	fixed := 0
	for _, arg := range args {
		if a, ok := arg.(*ast.Argument); ok && a.VariadicTkn == nil {
			fixed++
			if fixed > 1 {
				return
			}
		}
	}
	values, _ := boundArg(args, 0, "value")
	for _, value := range values {
		if !v.f.count() {
			return
		}
		v.f.sends = append(v.f.sends, sentValue{call, value})
	}
}

// senders collects the scopes that call send(). Which generator receives the
// value is not tracked, so it reaches every yield in the file.
func (p *filePaths) senders(ctx context.Context, all *scopeFacts) ([]*scopeFacts, error) {
	if len(all.sends) == 0 || len(all.yields) == 0 {
		return nil, nil
	}
	calls := make([]ast.Vertex, len(all.sends))
	for i, s := range all.sends {
		calls[i] = s.call
	}
	var out []*scopeFacts
	seen := make(map[ast.Vertex]bool)
	for _, scope := range p.tree.scopesOf(calls) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !seen[scope] {
			seen[scope] = true
			if f := p.executionFacts(scope); f != nil {
				out = append(out, f)
			}
		}
	}
	return out, nil
}
