package phptaint

import (
	"hash/maphash"
	"math"
	"math/bits"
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
	prefixes  map[ast.Vertex]int32 // value before each append RHS
	owned     map[string]int32     // the array a variable's element writes go to

	defined       map[int32]bool // definitions a bound frame has scheduled
	args          boundArgs      // scope is nil in an unbound frame
	repeat, shape uint64         // see repeatKey and shapeKey
}

// boundArgs are the arguments of one call. PHP matches them to parameters as
// it unpacks an array, so node is the array [first, ...$more, 'name' => $x].
type boundArgs struct {
	scope        *frame // where the arguments are evaluated
	node, site   int32
	invalidNames bool // named arguments cannot bind to this declaration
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
		args: boundArgs{scope: outer, node: g.unknownNode()},
	}
	g.bound[key] = f
	g.arguments(f, helper.args)
	return f
}

// maxRepeatDepth is how many levels of arrays, with the arguments as the first,
// a repeated call can pass. More is a limit: the arguments may never settle.
const maxRepeatDepth = 16

// maxSpreadLevels is how many arrays unpacked into one another keep the order
// of their elements. A helper that adds to a list on every call would never
// settle otherwise. Past it, any element can be at any position.
const maxSpreadLevels = 8

// repeatKey identifies the arguments of a call. A recursion can stop when it
// gets the same arguments again. Compare them together after propagation.
// Joining each parameter on its own would invent new combinations. A
// modified array gets a fresh site on every call, so compare its contents.
func (g *pathGraph) repeatKey(f *frame) uint64 { return g.argumentsKey(f, &f.repeat, g.texts.on) }

// shapeKey is the same without the exact texts the arguments can hold.
func (g *pathGraph) shapeKey(f *frame) uint64 { return g.argumentsKey(f, &f.shape, false) }

func (g *pathGraph) argumentsKey(f *frame, known *uint64, texts bool) uint64 {
	// enter solves the arguments and all their definitions before
	// returning. Later writes in a callee get their own site, so both
	// the frame and any unchanged arrays it passes on can reuse hashes.
	if *known == 0 {
		k := repeatKeys{g: g, texts: texts, seed: g.repeatSeed, sites: g.repeatSites, outer: math.MaxInt}
		key := k.value(f.args.node, maxRepeatDepth, 0)
		if f.args.invalidNames {
			key = k.join([]uint64{7, key})
		}
		if g.err == nil {
			*known = key
		}
	}
	return *known
}

type siteDepth struct {
	site          int32
	depth, levels uint8
	texts         bool
}

// Revisiting a projected array through an element can reveal its layout.
// Only a visit with the same view of the array closes a cycle.
type openArray struct {
	site   int32
	levels uint8
}

type repeatKeys struct {
	g     *pathGraph
	texts bool // compare exact texts as well
	seed  maphash.Seed
	sites map[siteDepth]uint64
	open  []openArray // the arrays around the current one
	outer int         // the outermost of them that something inside refers to
}

func (k *repeatKeys) value(node int32, depth, levels uint8) uint64 {
	g := k.g
	if !g.step() {
		return 0
	}
	v := g.nodes[node]
	if levels > 0 {
		levels = g.spreadLevel(v, levels, false)
	}
	var arrays []uint64
	for m := v.firstSite; m != 0 && g.step(); m = g.memberships[m-1].next {
		site := g.memberships[m-1].site
		if view := g.sites[site].projection; view != nil && levels > 0 {
			// Ordered unpacking follows the layout. With no order left,
			// the reader sees the projected elements at any offset.
			if levels < maxSpreadLevels {
				continue
			}
			site = view.site
		}
		if !g.grow() {
			return 0
		}
		arrays = append(arrays, k.array(site, depth, levels))
	}
	// Neither the order nor the number of equal arrays matters.
	if !g.work(len(arrays) * bits.Len(uint(len(arrays)))) {
		return 0
	}
	slices.Sort(arrays)
	parts := append([]uint64{uint64(v.relation), uint64(g.plainOf(node)), uint64(v.starts), uint64(v.plainStarts)}, slices.Compact(arrays)...) // #nosec G115 -- nonnegative relation ID
	if k.texts {
		parts = append(parts, g.textKey(node)...)
	}
	return k.join(parts)
}

func (k *repeatKeys) array(id int32, depth, levels uint8) uint64 {
	if up := slices.Index(k.open, openArray{id, levels}); up >= 0 {
		k.outer = min(k.outer, up)
		return k.join([]uint64{6, uint64(len(k.open) - up)}) // #nosec G115 -- positive
	}
	at := siteDepth{id, depth, levels, k.texts}
	if key, ok := k.sites[at]; ok {
		return key
	}
	around := k.outer
	k.outer = math.MaxInt
	key := k.contents(id, depth, levels)
	// A key that counts levels up to an array around this one only holds here.
	if k.outer >= len(k.open) && k.g.err == nil {
		k.sites[at] = key
		k.outer = math.MaxInt
	}
	k.outer = min(k.outer, around)
	return key
}

func (k *repeatKeys) contents(id int32, depth, levels uint8) uint64 {
	g := k.g
	site := g.sites[id]
	if g.isServerSite(id) || site.any == g.request {
		return k.join([]uint64{1, uint64(id)}) // #nosec G115 -- nonnegative index
	}
	if depth == 0 {
		g.err = errLocalityDepth
		return 0
	}
	if !g.reserve(1 + len(site.numbers) + len(site.keyed)) {
		return 0
	}
	k.open = append(k.open, openArray{id, levels})
	defer func() { k.open = k.open[:len(k.open)-1] }()
	next := min(levels+1, maxSpreadLevels)
	if site.unpacked != 0 {
		// A direct element read starts readArgument at zero. Only forwarding
		// through a spread continues the enclosing reader's traversal.
		if levels != 0 {
			levels = next
		}
		return k.join([]uint64{5, k.value(site.unpacked, depth, levels)})
	}
	if view := site.projection; view != nil {
		// A projection exposes the source elements and offset, never
		// its layout. The reader follows the original spread separately.
		offset := uint64(view.offset) // #nosec G115 -- hash the bits of signed keys too
		return k.join([]uint64{4, offset, k.array(view.site, depth, maxSpreadLevels)})
	}
	// store copies every write to any as well as one of keyed, unkeyed
	// or numeric. Walking that union again multiplies work on cycles.
	// Node zero is an unknown value, so its hash cannot stand for absence.
	parts := []uint64{2, uint64(len(site.numbers)), k.value(site.unkeyed, depth-1, 0), 0}
	if site.numeric != 0 {
		parts[3] = 1
		parts = append(parts, k.value(site.numeric, depth-1, 0))
	}
	if site.unordered {
		parts[0] = 3
	}
	if site.plainOnly {
		parts[0] += 8
	}
	layout, spread := g.layouts[id]
	if levels == maxSpreadLevels {
		layout = nil // argumentReader does not look at it either
	}
	if !g.reserve(len(layout)) || !g.work(len(site.keyed)*bits.Len(uint(len(site.keyed)))) {
		return 0
	}
	parts = slices.Grow(parts, len(site.numbers)+len(site.keyed)+2*len(layout)+2)
	numbers := len(parts)
	for _, n := range site.numbers {
		if g.err != nil {
			return 0
		}
		parts = append(parts, k.value(n, depth-1, 0))
	}
	if spread && layout == nil {
		parts = append(parts, 1)
	} else {
		parts = append(parts, 0)
	}
	parts = append(parts, uint64(len(layout)))
	for _, part := range layout {
		if g.err != nil {
			return 0
		}
		if part.spread {
			parts = append(parts, 1, k.value(part.value, depth, next))
		} else {
			parts = append(parts, 0, k.value(part.value, depth-1, 0))
		}
	}
	start := len(parts)
	for text, n := range site.keyed {
		if !g.work(1 + len(text)/64) {
			return 0
		}
		// store allocates numeric nodes in insertion order. Their
		// values above already account for references to open arrays.
		var value uint64
		if i, ok := slices.BinarySearch(site.numbers, n); ok {
			value = parts[numbers+i]
		} else {
			value = k.value(n, depth-1, 0)
		}
		parts = append(parts, k.join([]uint64{maphash.String(k.seed, text), value}))
	}
	slices.Sort(parts[start:])
	return k.join(parts)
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

func (g *pathGraph) arguments(f *frame, args []ast.Vertex) {
	bound := &f.args
	if !g.reserve(argumentState * len(args)) {
		return
	}
	items := make([]ast.Vertex, 0, len(args))
	for _, n := range args {
		arg, ok := n.(*ast.Argument)
		if !ok {
			continue
		}
		item := &ast.ExprArrayItem{Position: arg.Position, EllipsisTkn: arg.VariadicTkn, Val: arg.Expr}
		if arg.Name != nil && !g.chargeName(arg.Name) {
			return
		}
		if arg.Name != nil {
			// All invocations use the same key, even when the value changes.
			key := g.helpers.namedKeys[arg.Name]
			if key == nil {
				key = &ast.ScalarString{Value: []byte("'" + identifierText(arg.Name) + "'")}
				g.helpers.namedKeys[arg.Name] = key
			}
			item.Key = key
		}
		if arg.VariadicTkn != nil {
			item.Val = g.spreadOperand(arg.Expr, bound.scope)
			if g.spreadLiteral(item.Val, bound.scope) == nil {
				g.loose = true
			}
		}
		items = append(items, item)
	}
	bound.site, _ = g.arrayValues(bound.node, items, bound.scope, false)
	// Finish unpacking before testing defaults. Later calls may depend on
	// an array supplied to an earlier frame.
	if err := g.solve(); err != nil {
		g.err = err
	} else if g.texts.on {
		bound.invalidNames = !g.validArgumentNames(f, items)
	}
}

type argumentNames struct {
	positional int
	named      map[string]bool
}

// A named argument can collide with an earlier positional argument, even
// across an unpack. Check the original arguments, but use the solved
// array for each spread so forwarding and overwrites are accounted for.
func (g *pathGraph) validArgumentNames(f *frame, items []ast.Vertex) bool {
	var named map[string]bool
	positional := 0
	accept := func(key string) bool {
		if named == nil {
			named = map[string]bool{}
		}
		if named[key] {
			return false
		}
		named[key] = true
		p, ok := g.parametersOf(f.decl)[key]
		if !ok {
			return acceptsExtraNames(f.decl)
		}
		return p.variadic || p.index >= positional
	}
	for _, n := range items {
		if !g.step() {
			return false
		}
		item := n.(*ast.ExprArrayItem)
		if item.EllipsisTkn == nil {
			if item.Key == nil {
				if named != nil {
					return false
				}
				positional++
			} else if !accept(g.keyOf(item.Key).text) {
				return false
			}
			continue
		}
		node := g.expr(item.Val, f.args.scope)
		site, count := g.actualArrays(node)
		if count != 1 || site.unordered || site.projection != nil {
			continue
		}
		if site.unpacked != 0 {
			keys := g.texts.forwarded[site.unpacked]
			if keys.positional > 0 && named != nil || !g.reserve(len(keys.named)) {
				return false
			}
			positional += keys.positional
			for key := range keys.named {
				if !g.work(1+len(key)/64) || !accept(key) {
					return false
				}
			}
			continue
		}
		if len(site.numbers) > 0 && named != nil {
			return false
		}
		positional += len(site.numbers)
		if len(site.numbers) == len(site.keyed) {
			continue
		}
		if !g.reserve(len(site.keyed) - len(site.numbers)) {
			return false
		}
		for key, element := range site.keyed {
			if !g.work(1 + len(key)/64) {
				return false
			}
			if _, numeric := arrayIndex(key); numeric {
				continue
			}
			// Element nodes are allocated in insertion order. A named
			// element before the last positional one invalidates the call.
			if len(site.numbers) > 0 && element < site.numbers[len(site.numbers)-1] || !accept(key) {
				return false
			}
		}
	}
	if acceptsExtraNames(f.decl) && g.layouts[f.args.site] != nil {
		g.texts.forwarded[f.args.node] = argumentNames{positional, named}
	}
	return true
}

type parameter struct {
	index     int
	variadic  bool
	reference bool
	promoted  bool       // it also declares a property
	hint      ast.Vertex // declared parameter type
	value     ast.Vertex // the default, nil if there is none
}

func declaredParams(decl ast.Vertex) []ast.Vertex {
	switch d := decl.(type) {
	case *ast.StmtFunction:
		return d.Params
	case *ast.StmtClassMethod:
		return d.Params
	}
	return nil
}

func acceptsExtraNames(decl ast.Vertex) bool {
	params := declaredParams(decl)
	if len(params) == 0 {
		return false
	}
	last, ok := params[len(params)-1].(*ast.Parameter)
	return ok && last.VariadicTkn != nil
}

// parametersOf returns the parameters of a function or method by name. Other
// declarations have none a call in this file is matched to.
func (g *pathGraph) parametersOf(decl ast.Vertex) map[string]parameter {
	params := declaredParams(decl)
	if params == nil {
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
					index: i, hint: p.Type, variadic: p.VariadicTkn != nil, reference: p.AmpersandTkn != nil, promoted: len(p.Modifiers) > 0, value: p.DefaultValue,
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
	if bound.invalidNames {
		// Retain legacy relation proofs without inventing exact arguments.
		g.loose = true
		input := g.node(relNone, 0)
		g.link(g.withoutText(input), pathLink{kind: linkCopy, to: node})
		node = input
	}
	if p.variadic {
		// Only a parameter that takes everything keeps the positions.
		switch {
		case p.index != 0:
			g.loose = true
		case g.layouts[bound.site] != nil:
			site := g.site(0, 0)
			if g.err == nil {
				g.sites[site].unpacked = bound.node
				g.member(node, site)
				g.join(node, relUnknown, g.nodes[bound.node].starts)
			}
		default:
			g.link(bound.node, pathLink{kind: linkCopy, to: node})
		}
		return
	}
	g.linkKey(bound.node, arrayKey{text: name, known: true}, node)
	args := g.nodes[bound.node]
	site := bound.site
	supplied := args.starts&startsParam != 0
	if g.layouts[site] != nil {
		actual, plain := g.argumentSupply(bound.node, p.index, name, node)
		if p.value != nil && !supplied && actual && !plain {
			g.link(g.withoutText(g.expr(p.value, g.unbound(f.decl))), pathLink{kind: linkCopy, to: node})
		}
		supplied = actual || supplied
	} else {
		g.linkKey(bound.node, arrayKey{text: strconv.Itoa(p.index), known: true}, node)
		_, named := g.sites[site].keyed[name]
		supplied = supplied || named || len(g.sites[site].numbers) > p.index
	}
	if p.value != nil && !supplied {
		g.link(g.expr(p.value, g.unbound(f.decl)), pathLink{kind: linkCopy, to: node})
	}
}
