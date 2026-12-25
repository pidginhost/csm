package phptaint

import (
	"encoding/binary"
	"strconv"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// frame is one evaluation of the variables of a declaration, nil for the top
// level. The unbound frame knows nothing about the parameters. A bound frame
// has the arguments of one call, evaluated in the frame of its caller.
type frame struct {
	decl      ast.Vertex
	exprs     map[ast.Vertex]int32
	variables map[string]int32
	owned     map[string]int32 // the array a variable's element writes go to

	defined map[int32]bool // definitions a bound frame has scheduled
	args    boundArgs      // scope is nil in an unbound frame
}

// boundArgs are the arguments of one call. PHP matches them to parameters as
// it unpacks an array, so node is the array [first, ...$more, 'name' => $x].
type boundArgs struct {
	args  []ast.Vertex
	scope *frame // where the arguments are evaluated
	node  int32
}

type frameKey struct {
	call  int32
	outer *frame
}

// What a frame and one argument cost next to a value or a link.
const (
	frameState    = 24
	argumentState = 4
)

func (g *pathGraph) unbound(decl ast.Vertex) *frame {
	f, ok := g.frames[decl]
	if !ok {
		f = &frame{decl: decl, exprs: g.exprs, variables: map[string]int32{}, owned: map[string]int32{}}
		g.frames[decl] = f
		g.reserve(frameState)
	}
	return f
}

// enter gives each invocation its own variables, including calls to self.
func (g *pathGraph) enter(call int32, outer *frame) *frame {
	key := frameKey{call, outer}
	if f, ok := g.bound[key]; ok {
		return f
	}
	if !g.reserve(frameState) {
		return nil
	}
	helper := &g.helpers.calls[call]
	f := &frame{
		decl: helper.callee, exprs: map[ast.Vertex]int32{}, variables: map[string]int32{},
		owned: map[string]int32{}, defined: map[int32]bool{},
		args: boundArgs{helper.args, outer, g.unknownNode()},
	}
	g.bound[key] = f
	g.arguments(f.args)
	return f
}

// A recursive call can stop when the same site sees the same tuple of
// argument values again. Compare after propagation, including array sites.
// Joining each parameter independently would invent new combinations.
func (g *pathGraph) repeatKey(call int32, f *frame) string {
	buf := binary.LittleEndian.AppendUint32(nil, uint32(call)) // #nosec G115 -- index in helpers.calls
	// A literal creates a fresh array site every time. Its keys and
	// order are fixed by the call syntax, so compare its values instead.
	var values []ast.Vertex
	for _, n := range f.args.args {
		if !g.step() {
			return ""
		}
		if a, ok := n.(*ast.Argument); ok {
			values = append(values, a.Expr)
		}
	}
	for len(values) > 0 {
		if !g.grow() {
			return ""
		}
		expr := values[len(values)-1]
		values = values[:len(values)-1]
		if array, ok := expr.(*ast.ExprArray); ok {
			if !g.work(1 + len(array.Items)) {
				return ""
			}
			values = append(values, itemValues(array.Items)...)
			continue
		}
		v := g.nodes[g.expr(expr, f.args.scope)]
		buf = binary.LittleEndian.AppendUint32(buf, uint32(v.relation)) // #nosec G115 -- nonnegative relation ID
		buf = append(buf, byte(v.starts))
		for m := v.firstSite; m != 0; m = g.memberships[m-1].next {
			if !g.grow() {
				return ""
			}
			buf = binary.LittleEndian.AppendUint32(buf, uint32(g.memberships[m-1].site)+1) // #nosec G115 -- bounded by maxState
		}
		buf = binary.LittleEndian.AppendUint32(buf, 0)
	}
	return string(buf)
}

func (g *pathGraph) reserve(units int) bool {
	if !g.work(units) {
		return false
	}
	g.state += units
	if g.state > g.maxState {
		g.err = errLocalityState
	}
	return g.err == nil
}

// scheduled reports whether a frame has seen a definition before.
func (g *pathGraph) scheduled(f *frame, definition int32) bool {
	if f.defined != nil {
		seen := f.defined[definition]
		if !seen {
			g.grow()
			f.defined[definition] = true
		}
		return seen
	}
	seen := g.defined[definition]
	g.defined[definition] = true
	return seen
}

func (g *pathGraph) arguments(bound boundArgs) {
	if !g.reserve(argumentState * len(bound.args)) {
		return
	}
	items := make([]ast.Vertex, 0, len(bound.args))
	for _, n := range bound.args {
		arg, ok := n.(*ast.Argument)
		if !ok {
			continue
		}
		item := &ast.ExprArrayItem{Position: arg.Position, EllipsisTkn: arg.VariadicTkn, Val: arg.Expr}
		if arg.Name != nil && !g.chargeName(arg.Name) {
			return
		}
		if name := identifierText(arg.Name); name != "" {
			item.Key = &ast.ScalarString{Value: []byte("'" + name + "'")}
		}
		if arg.VariadicTkn != nil && g.spreadLiteral(arg.Expr, bound.scope) == nil {
			g.loose = true
		}
		items = append(items, item)
	}
	g.array(bound.node, items, bound.scope)
	// Finish unpacking before testing defaults. Later calls may depend on
	// an array supplied to an earlier frame.
	if err := g.solve(); err != nil {
		g.err = err
	}
}

type parameter struct {
	index     int
	variadic  bool
	reference bool
	hint      ast.Vertex // declared parameter type
	value     ast.Vertex // the default, nil if there is none
}

// parametersOf returns the parameters of a function or method by name. Other
// declarations have none a call in this file is matched to.
func (g *pathGraph) parametersOf(decl ast.Vertex) map[string]parameter {
	var params []ast.Vertex
	switch d := decl.(type) {
	case *ast.StmtFunction:
		params = d.Params
	case *ast.StmtClassMethod:
		params = d.Params
	default:
		return nil
	}
	known, ok := g.parameters[decl]
	if !ok {
		known = make(map[string]parameter, len(params))
		for i, n := range params {
			p, isParam := n.(*ast.Parameter)
			if !isParam || !g.grow() {
				continue
			}
			if v, isVar := p.Var.(*ast.ExprVariable); isVar {
				known[varName(v.Name)] = parameter{
					index: i, hint: p.Type, variadic: p.VariadicTkn != nil, reference: p.AmpersandTkn != nil, value: p.DefaultValue,
				}
			}
		}
		g.parameters[decl] = known
	}
	return known
}

// bindParameter gives a variable that is a parameter the values its callers
// pass.
func (g *pathGraph) bindParameter(f *frame, name string, node int32) {
	p, ok := g.parametersOf(f.decl)[name]
	if !ok {
		return
	}
	if f.args.scope == nil {
		g.join(node, relUnknown, startsOther|startsParam)
		return
	}
	// The value is read, but writes through the reference are not followed.
	g.loose = g.loose || p.reference
	bound := f.args
	if p.variadic {
		// Only a parameter that takes everything keeps the positions.
		if p.index == 0 {
			g.link(bound.node, pathLink{kind: linkCopy, to: node})
		} else {
			g.loose = true
		}
		return
	}
	g.linkKey(bound.node, arrayKey{text: strconv.Itoa(p.index), known: true}, node)
	g.linkKey(bound.node, arrayKey{text: name, known: true}, node)
	if p.value != nil && !g.supplied(bound, p.index, name) {
		g.link(g.expr(p.value, g.unbound(f.decl)), pathLink{kind: linkCopy, to: node})
	}
}

// A spread may still depend on the caller. Applying a default in that
// case would let it override a value provided by an outer frame.
func (g *pathGraph) supplied(bound boundArgs, index int, name string) bool {
	n := g.nodes[bound.node]
	if n.starts&startsParam != 0 {
		return true
	}
	// Every spread can have several array values. A key from just one
	// alternative does not rule out the default on the others.
	for _, node := range bound.args {
		if !g.step() {
			return false
		}
		arg, ok := node.(*ast.Argument)
		if !ok {
			continue
		}
		switch {
		case arg.Name != nil:
			if g.chargeName(arg.Name) && identifierText(arg.Name) == name {
				return true
			}
		case arg.VariadicTkn != nil:
			value := g.nodes[g.expr(arg.Expr, bound.scope)]
			count, named := g.spreadSupply(value, index, name)
			if named {
				return true
			}
			index -= count
		default:
			index--
		}
		if index < 0 {
			return true
		}
	}
	return false
}

// spreadSupply counts guaranteed positional arguments and tests the named
// key. Projections are parts of a spread literal, not alternative literals.
func (g *pathGraph) spreadSupply(value pathNode, index int, name string) (int, bool) {
	count, named, arrays := index+1, true, 0
	projected := 0
	projectedName := false
	for m := value.firstSite; m != 0; m = g.memberships[m-1].next {
		if !g.work(1 + len(name)/64) {
			return 0, false
		}
		site := g.sites[g.memberships[m-1].site]
		if view := site.projection; view != nil {
			source := g.sites[view.site]
			if view.offset >= 0 {
				projected = max(projected, int(view.offset)+len(source.numbers))
			}
			_, has := source.keyed[name]
			projectedName = projectedName || has
			continue
		}
		arrays++
		_, has := site.keyed[name]
		named = named && has
		count = min(count, len(site.numbers))
	}
	if arrays == 0 {
		return 0, false
	}
	if arrays == 1 {
		return max(count, projected), named || projectedName
	}
	return count, named
}
