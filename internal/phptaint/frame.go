package phptaint

import (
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
	args    []boundArgs    // empty in an unbound frame
}

// boundArgs are the arguments of one call. PHP matches them to parameters as
// it unpacks an array, so node is the array [first, ...$more, 'name' => $x].
type boundArgs struct {
	args  []ast.Vertex
	scope *frame // where the arguments are evaluated
	node  int32
}

type frameKey struct {
	call     int32
	outer    *frame
	executed bool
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

// enter returns the frame a call runs its helper in. executed says that the
// content is executed inside the helper and not returned from it.
func (g *pathGraph) enter(call int32, outer *frame, executed bool) *frame {
	key := frameKey{call, outer, executed}
	if f, ok := g.bound[key]; ok {
		return f
	}
	helper := &g.helpers.calls[call]
	f := &frame{
		decl: helper.callee, exprs: map[ast.Vertex]int32{}, variables: map[string]int32{},
		owned: map[string]int32{}, defined: map[int32]bool{},
	}
	if !g.reserve(frameState) {
		return f
	}
	g.bound[key] = f
	// A helper that calls itself runs again inside this one, with arguments
	// that can depend on these. If its content is returned, only the calls it
	// returns count. Reading a parameter links it to every entry of f.args, so
	// list them all before evaluating any.
	repeats := g.helpers.repeats[helper.callee]
	if executed {
		repeats = g.helpers.own[helper.callee]
	}
	f.args = append(f.args, boundArgs{helper.args, outer, g.unknownNode()})
	for _, i := range repeats {
		f.args = append(f.args, boundArgs{g.helpers.calls[i].args, f, g.unknownNode()})
	}
	for _, bound := range f.args {
		g.arguments(bound)
	}
	return f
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
		if name := identifierText(arg.Name); name != "" {
			item.Key = &ast.ScalarString{Value: []byte("'" + name + "'")}
		}
		if arg.VariadicTkn != nil && arrayItems(arg.Expr) == nil {
			g.loose = true
		}
		items = append(items, item)
	}
	g.array(bound.node, items, bound.scope)
}

type parameter struct {
	index     int
	variadic  bool
	reference bool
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
					index: i, variadic: p.VariadicTkn != nil, reference: p.AmpersandTkn != nil, value: p.DefaultValue,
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
	if len(f.args) == 0 {
		g.join(node, relUnknown, startsOther|startsParam)
		return
	}
	// The value is read, but writes through the reference are not followed.
	g.loose = g.loose || p.reference
	for _, bound := range f.args {
		if p.variadic {
			// Only a parameter that takes everything keeps the positions.
			if p.index == 0 {
				g.link(bound.node, pathLink{kind: linkCopy, to: node})
			} else {
				g.loose = true
			}
			continue
		}
		g.linkKey(bound.node, arrayKey{text: strconv.Itoa(p.index), known: true}, node)
		g.linkKey(bound.node, arrayKey{text: name, known: true}, node)
		if p.value != nil && !g.supplied(bound, p.index, name) {
			g.link(g.expr(p.value, g.unbound(f.decl)), pathLink{kind: linkCopy, to: node})
		}
	}
}

// supplied reports whether a call is sure to pass a parameter, so that its
// default does not apply.
func (g *pathGraph) supplied(bound boundArgs, index int, name string) bool {
	var cursor arrayCursor
	for _, n := range bound.args {
		arg, ok := n.(*ast.Argument)
		if !ok || !g.step() {
			continue
		}
		switch {
		case arg.Name != nil:
			if identifierText(arg.Name) == name {
				return true
			}
			continue
		case arg.VariadicTkn != nil:
			for _, entry := range arrayItems(arg.Expr) {
				item, isItem := entry.(*ast.ExprArrayItem)
				if isItem && g.step() && item.Key != nil && keyOf(item.Key) == (arrayKey{text: name, known: true}) {
					return true
				}
			}
			g.advanceSpread(&cursor, arg.Expr, bound.scope)
		default:
			cursor.next++
		}
		if cursor.next > index {
			return true
		}
	}
	return false
}
