package phptaint

import "github.com/VKCOM/php-parser/pkg/ast"

// boundArg returns the expression a call passes for one parameter, by
// position or by its case-sensitive name. A spread at or before the position
// can supply any later parameter, and an empty one leaves that to the next,
// so every spread is returned with certain false: good enough to follow
// content through, not to say what the value is.
func boundArg(args []ast.Vertex, index int, name string) (exprs []ast.Vertex, certain bool) {
	var spreads []ast.Vertex
	for i, node := range args {
		arg, ok := node.(*ast.Argument)
		if !ok {
			continue
		}
		switch {
		case arg.Name != nil:
			if id, isID := arg.Name.(*ast.Identifier); isID && string(id.Value) == name {
				return []ast.Vertex{arg.Expr}, true
			}
		case arg.VariadicTkn != nil:
			spreads = append(spreads, arg.Expr)
		case i == index && len(spreads) == 0:
			return []ast.Vertex{arg.Expr}, true
		}
	}
	return spreads, false
}
