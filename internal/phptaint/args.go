package phptaint

import (
	"slices"

	"github.com/VKCOM/php-parser/pkg/ast"
)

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
		case i == index:
			return []ast.Vertex{arg.Expr}, true
		}
	}
	return spreads, false
}

type parameterRef struct {
	index int
	name  string
}

// outputParameters are builtins that store text from one argument in another.
var outputParameters = map[string]struct{ from, to parameterRef }{
	"preg_match":     {parameterRef{1, "subject"}, parameterRef{2, "matches"}},
	"preg_match_all": {parameterRef{1, "subject"}, parameterRef{2, "matches"}},
	"parse_str":      {parameterRef{0, "string"}, parameterRef{1, "result"}},
	"mb_parse_str":   {parameterRef{0, "string"}, parameterRef{1, "result"}},
}

// outputs lists what the calls of this scope store in their arguments. Call
// names can still be aliases during collection, so it reads them on demand.
func (f *scopeFacts) outputs() []assignSite {
	var out []assignSite
	for _, call := range f.callNodes {
		params, ok := outputParameters[calleeName(call.Function)]
		if !ok {
			continue
		}
		target, certain := boundArg(call.Args, params.to.index, params.to.name)
		if !certain {
			continue
		}
		inputs, _ := boundArg(call.Args, params.from.index, params.from.name)
		for _, input := range inputs {
			out = append(out, assignSite{call, target[0], input})
		}
	}
	return out
}

// writeTargets lists the expressions this scope writes to rather than reads.
func (f *scopeFacts) writeTargets() []ast.Vertex {
	targets := slices.Clip(f.writes)
	for _, a := range f.outputs() {
		targets = append(targets, a.target)
	}
	return targets
}
