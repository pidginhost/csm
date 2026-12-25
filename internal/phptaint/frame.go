package phptaint

import (
	"hash/maphash"
	"slices"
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

// maxRepeatDepth is how many levels of arrays, with the arguments as the first,
// tell repeated calls apart. Deeper changes are recorded as not followed.
const maxRepeatDepth = 4

// repeatKey identifies the arguments of a call. A recursion can stop when it
// gets the same arguments again. Compare them after propagation and together: joining each parameter on its
// own would invent new combinations. Arrays compare by their contents, since a
// helper that changes one makes a new array on every call.
func (g *pathGraph) repeatKey(f *frame) uint64 {
	k := repeatKeys{g: g, seed: g.repeatSeed, sites: map[siteDepth]uint64{}}
	return k.value(f.args.node, maxRepeatDepth)
}

type siteDepth struct {
	site  int32
	depth int
}

type repeatKeys struct {
	g     *pathGraph
	seed  maphash.Seed
	sites map[siteDepth]uint64
}

func (k *repeatKeys) value(node int32, depth int) uint64 {
	g := k.g
	if !g.step() {
		return 0
	}
	v := g.nodes[node]
	var arrays []uint64
	for m := v.firstSite; m != 0 && g.step(); m = g.memberships[m-1].next {
		arrays = append(arrays, k.array(g.memberships[m-1].site, depth))
	}
	// Neither the order nor the number of equal arrays matters.
	slices.Sort(arrays)
	parts := append([]uint64{uint64(v.relation), uint64(v.starts)}, slices.Compact(arrays)...) // #nosec G115 -- nonnegative relation ID
	return k.join(parts)
}

func (k *repeatKeys) array(id int32, depth int) uint64 {
	g := k.g
	at := siteDepth{id, depth}
	if key, ok := k.sites[at]; ok {
		return key
	}
	site := g.sites[id]
	if id == g.serverSite || site.any == g.request {
		return k.join([]uint64{1, uint64(id)}) // #nosec G115 -- nonnegative index
	}
	if depth == 0 {
		g.loose = true
		return 0
	}
	if !g.grow() {
		return 0
	}
	parts := []uint64{2, k.value(site.any, depth-1), k.value(site.unkeyed, depth-1), k.value(site.numeric, depth-1)}
	if site.unordered {
		parts[0] = 3
	}
	if view := site.projection; view != nil {
		parts = append(parts, uint64(int64(view.offset)+1)) // #nosec G115 -- offset is -1 or more
		site = g.sites[view.site]
	}
	for _, n := range site.numbers {
		parts = append(parts, k.value(n, depth-1))
	}
	var keyed []uint64
	for text, n := range site.keyed {
		if !g.work(1 + len(text)/64) {
			return 0
		}
		keyed = append(keyed, k.join([]uint64{maphash.String(k.seed, text), k.value(n, depth-1)}))
	}
	slices.Sort(keyed)
	key := k.join(append(parts, keyed...))
	k.sites[at] = key
	return key
}

func (k *repeatKeys) join(parts []uint64) uint64 {
	var h maphash.Hash
	h.SetSeed(k.seed)
	for _, part := range parts {
		maphash.WriteComparable(&h, part)
	}
	return h.Sum64()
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
