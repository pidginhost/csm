package phptaint

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// arrayCursor tracks the next implicit index until it depends on an
// unknown key or spread. List positions also count skipped entries.
type arrayCursor struct {
	next    int
	unknown bool
	indexed bool // PHP 8.3+ advances even from a negative first integer key
}

func (c *arrayCursor) key(g *pathGraph, item *ast.ExprArrayItem) arrayKey {
	if item.Key == nil && c.unknown {
		return arrayKey{appended: true}
	}
	key := arrayKey{text: strconv.Itoa(c.next), known: true}
	if item.Key != nil {
		key = g.keyOf(item.Key)
	}
	if !key.known {
		c.unknown = true
	} else if at, numeric := arrayIndex(key.text); numeric && (at >= c.next || !c.indexed && g.texts.on) {
		c.indexed = true
		if at == math.MaxInt {
			c.unknown = true
		} else {
			c.next = at + 1
		}
	}
	return key
}

// An array literal reads its references back from the assigned variable.
// A list writes its references back into the corresponding source elements.
func (g *pathGraph) reverseReferences(root ast.Vertex, base int32, scope *frame, list bool) {
	type task struct {
		array ast.Vertex
		base  int32
	}
	work := []task{{root, base}}
	for len(work) > 0 && g.step() {
		t := work[len(work)-1]
		work = work[:len(work)-1]
		var cursor arrayCursor
		legacy := arrayCursor{indexed: true}
		for i, n := range arrayItems(t.array) {
			if !g.step() {
				return
			}
			item, ok := n.(*ast.ExprArrayItem)
			if !ok || item.Val == nil {
				continue
			}
			if list {
				cursor.next = i
			}
			if item.EllipsisTkn != nil {
				g.advanceSpread(&cursor, item.Val, scope, false)
				if g.texts.on && !list {
					g.advanceSpread(&legacy, item.Val, scope, true)
				}
				continue
			}
			key := cursor.key(g, item)
			old := key
			if g.texts.on && !list {
				old = legacy.key(g, item)
			}
			ref := item.AmpersandTkn != nil
			if !ref && arrayItems(item.Val) == nil {
				continue
			}
			if list {
				if ref {
					g.store(t.base, key, g.expr(item.Val, scope))
				} else {
					array, site := g.newArray()
					g.store(t.base, key, array)
					work = append(work, task{item.Val, site})
				}
			} else {
				element := g.unknownNode()
				g.linkKey(t.base, key, element)
				if old != key {
					previous := g.unknownNode()
					g.linkKey(t.base, old, previous)
					g.link(g.withoutText(previous), pathLink{kind: linkCopy, to: element})
				}
				if ref {
					g.assignTasks = append(g.assignTasks, assignTask{item.Val, scope, element})
				} else {
					work = append(work, task{item.Val, element})
				}
			}
		}
	}
}

type spreadSizeKey struct {
	literal *ast.ExprArray
	legacy  bool
}

// Only a unique literal definition fixes how many numeric positions an
// unpack occupies. Never infer a length from the sites seen so far.
func (g *pathGraph) advanceSpread(c *arrayCursor, expr ast.Vertex, scope *frame, legacy bool) {
	if c.unknown {
		return
	}
	literal := g.spreadLiteral(expr, scope)
	if literal == nil {
		c.unknown = true
		return
	}
	lookup := spreadSizeKey{literal, legacy}
	size, known := g.counts[lookup]
	if !known {
		inner := arrayCursor{indexed: legacy}
		numbers := map[int]bool{}
		for _, n := range literal.Items {
			if !g.step() {
				return
			}
			item, ok := n.(*ast.ExprArrayItem)
			if !ok || item.Val == nil {
				continue
			}
			if item.EllipsisTkn != nil {
				inner.unknown = true
				break
			}
			key := inner.key(g, item)
			if inner.unknown {
				break
			}
			if index, numeric := arrayIndex(key.text); numeric {
				numbers[index] = true
			}
		}
		size = len(numbers)
		if inner.unknown {
			size = -1
		}
		if !g.grow() {
			return
		}
		g.counts[lookup] = size
	}
	if size < 0 || c.next > math.MaxInt-size {
		c.unknown = true
		return
	}
	c.next += size
	c.indexed = c.indexed || size > 0
}

func (g *pathGraph) spreadLiteral(expr ast.Vertex, scope *frame) *ast.ExprArray {
	if v, ok := expr.(*ast.ExprVariable); ok && g.chargeName(v.Name) {
		name := varName(v.Name)
		defs := g.index.variables[varKey{scope.decl, name}]
		if _, param := g.parametersOf(scope.decl)[name]; len(defs) == 1 && !param {
			d := g.index.definitions[defs[0]]
			if _, plain := d.target.(*ast.ExprVariable); plain && d.kind == defineAssign {
				expr = d.expr
			}
		}
	}
	literal, _ := expr.(*ast.ExprArray)
	return literal
}

// A known spread can overwrite a string key, or be overwritten by a
// later explicit key. Resolve duplicates before renumbering its integers.
// The depth bound also stops self-referential variable definitions.
func (g *pathGraph) flatItems(items []ast.Vertex, scope *frame, depth int) (flat []ast.Vertex, changed, ok bool) {
	start := 0
	for i, n := range items {
		if !g.step() {
			return nil, false, false
		}
		item, ok := n.(*ast.ExprArrayItem)
		if !ok || item.EllipsisTkn == nil {
			continue
		}
		operand := item.Val
		for g.step() {
			group, bracketed := operand.(*ast.ExprBrackets)
			if !bracketed {
				break
			}
			operand = group.Expr
		}
		list := g.spreadLiteral(operand, scope)
		if list == nil || depth >= maxSpreadLevels {
			return nil, false, false
		}
		inner, _, ok := g.flatItems(list.Items, scope, depth+1)
		if !ok || !g.reserve(i-start+argumentState*len(inner)) {
			return nil, false, false
		}
		flat = append(flat, items[start:i]...)
		start = i + 1
		var cursor arrayCursor
		positions := map[string]int{}
		for _, entry := range inner {
			el, ok := entry.(*ast.ExprArrayItem)
			if !ok || !g.step() {
				return nil, false, false
			}
			key := cursor.key(g, el)
			if !key.known {
				return nil, false, false
			}
			var added ast.Vertex = el
			if _, numeric := arrayIndex(key.text); numeric {
				added = &ast.ExprArrayItem{Val: el.Val}
			}
			if pos, exists := positions[key.text]; exists {
				g.texts.replaced[el.Val] = true
				flat[pos] = added
			} else {
				positions[key.text] = len(flat)
				flat = append(flat, added)
			}
		}
	}
	if start == 0 {
		return items, false, true
	}
	if !g.reserve(len(items) - start) {
		return nil, false, false
	}
	return append(flat, items[start:]...), true, true
}

func (g *pathGraph) array(node int32, items []ast.Vertex, scope *frame) {
	actual, expanded := items, false
	if g.texts.on {
		if flat, changed, ok := g.flatItems(items, scope, 0); ok && changed {
			actual, expanded = flat, true
		}
	}
	_, shifted := g.arrayValues(node, actual, scope, false)
	if (expanded || shifted) && g.err == nil {
		// Keep plain proofs from projections and PHP before 8.3,
		// where implicit keys started at zero after a negative key.
		g.arrayValues(node, items, scope, true)
	}
}

func (g *pathGraph) arrayValues(node int32, items []ast.Vertex, scope *frame, legacy bool) (int32, bool) {
	site := g.site(g.node(relNone, 0), g.node(relNone, 0))
	if g.err != nil {
		return 0, false
	}
	g.sites[site].plainOnly = legacy
	g.member(node, site)
	// Only an explicit key can overwrite a previous element. Keep the
	// insertion position and use the final value for decoding.
	var last map[string]int
	lastExplicit := -1
	if g.texts.on && !legacy {
		for i, n := range items {
			if !g.step() {
				return 0, false
			}
			if item, ok := n.(*ast.ExprArrayItem); ok && item.Key != nil {
				if key := g.keyOf(item.Key); key.known {
					if last == nil {
						last = map[string]int{}
					}
					last[key.text] = i
					lastExplicit = i
				}
			}
		}
	}
	cursor := arrayCursor{indexed: legacy}
	shifted := false
	// A projection alone loses which elements belong to each alternative
	// of a spread. Keep the insertion order for argument unpacking.
	var layout []unpackPart
	var spreads []spreadSpec
	for i, n := range items {
		if !g.step() {
			return 0, false
		}
		item, ok := n.(*ast.ExprArrayItem)
		if !ok || item.Val == nil {
			continue
		}
		value := g.expr(item.Val, scope)
		if legacy {
			value = g.withoutText(value)
		}
		if item.Key == nil && cursor.next < 0 && !cursor.unknown {
			shifted = true
		}
		if item.EllipsisTkn != nil {
			if len(spreads) == 0 && !g.sites[site].unordered {
				if !g.reserve(len(items)) {
					return 0, false
				}
				layout = make([]unpackPart, 0, len(items))
				for _, number := range g.sites[site].numbers {
					layout = append(layout, unpackPart{value: number})
				}
			}
			if layout != nil {
				layout = append(layout, unpackPart{value: value, spread: true})
			}
			offset := unknownOffset
			if !cursor.unknown && cursor.next <= MaxSourceBytes {
				offset = cursor.next
			}
			spec := spreadSpec{from: value, offset: offset, at: i, site: site}
			if i < lastExplicit {
				spec.last = last
			}
			if !g.reserve(2) {
				return 0, false
			}
			spreads = append(spreads, spec)
			g.sites[site].unordered = true
			g.advanceSpread(&cursor, item.Val, scope, legacy)
			continue
		}
		key := cursor.key(g, item)
		numbers := len(g.sites[site].numbers)
		replaced := key.known && last[key.text] > i
		if replaced {
			// Preserve the original relation for ordinary path reads.
			value = g.withoutText(value)
		}
		g.store(site, key, value)
		if g.texts.on && !legacy && key.known {
			element := g.sites[site].keyed[key.text]
			if replaced || g.texts.replaced[item.Val] {
				g.texts.withheld = append(g.texts.withheld, element)
			}
			// Different list positions can read the same variable.
			if !replaced && g.grow() {
				g.texts.inputs[element] = value
			}
		}
		if layout != nil {
			switch {
			case key.appended:
				layout = append(layout, unpackPart{value: value})
			case !key.known:
				layout = nil
			case len(g.sites[site].numbers) > numbers:
				// Explicit numeric keys before a spread are renumbered
				// in insertion order. Later keys may overwrite it.
				if item.Key != nil {
					layout = nil
				} else {
					layout = append(layout, unpackPart{value: g.sites[site].numbers[numbers]})
				}
			}
		}
	}
	if len(spreads) > 0 {
		g.layouts[site] = layout
		// Linking a solved argument can deliver its elements immediately.
		// All later keys must already exist when that happens.
		for _, spec := range spreads {
			if g.err != nil {
				return 0, false
			}
			g.spreadSpecs = append(g.spreadSpecs, spec)
			g.link(spec.from, pathLink{kind: linkSpread, to: node, other: int32(len(g.spreadSpecs) - 1)}) // #nosec G115 -- one per link
		}
	}
	return site, shifted
}

// A spread supplied by a caller may only become known during solve.
// Keep its original positions for plain proofs, but hide any element
// whose destination key was subsequently overwritten.
type spreadSpec struct {
	from, site int32
	offset, at int
	last       map[string]int
}

func (g *pathGraph) spreadSource(id int32, spec spreadSpec) int32 {
	src := g.sites[id]
	if spec.last == nil || src.plainOnly || src.unordered || src.projection != nil || len(src.keyed) == 0 {
		return id
	}
	visible := func(key string, value int32) int32 {
		if spec.last[key] <= spec.at {
			return value
		}
		g.texts.withheld = append(g.texts.withheld, g.sites[spec.site].keyed[key])
		return g.withoutText(value)
	}
	dst := g.site(g.node(relNone, 0), src.unkeyed)
	for pos, value := range src.numbers {
		if !g.step() {
			return 0
		}
		if spec.offset != unknownOffset && spec.offset <= math.MaxInt-pos {
			value = visible(strconv.Itoa(spec.offset+pos), value)
		}
		g.store(dst, arrayKey{text: strconv.Itoa(pos), known: true}, value)
	}
	for k, value := range src.keyed {
		if !g.work(1 + len(k)/64) {
			return 0
		}
		if _, numeric := arrayIndex(k); numeric {
			continue
		}
		g.store(dst, arrayKey{text: k, known: true}, visible(k, value))
	}
	return dst
}

// arrayKey is an exact PHP array key, an append, or a dynamic key.
type arrayKey struct {
	text            string
	known, appended bool
}

// A frame can materialize the same identifier or literal key again for
// every call. Account for the retained bytes before copying the text.
func (g *pathGraph) chargeName(n ast.Vertex) bool {
	if span, ok := spanOf(n); ok && span.end-span.start >= 32 {
		return g.reserve((span.end - span.start) / 32)
	}
	return g.err == nil
}

func (g *pathGraph) keyOf(n ast.Vertex) arrayKey {
	if !g.chargeName(n) {
		return arrayKey{}
	}
	if n == nil {
		return arrayKey{appended: true}
	}
	negative, signed := false, false
	for {
		switch v := n.(type) {
		case *ast.ExprBrackets:
			n = v.Expr
		case *ast.ExprUnaryMinus:
			signed = true
			negative = !negative
			n = v.Expr
		case *ast.ExprUnaryPlus:
			signed = true
			n = v.Expr
		default:
			return literalKey(n, signed, negative)
		}
	}
}

func literalKey(n ast.Vertex, signed, negative bool) arrayKey {
	var number int
	switch v := n.(type) {
	case *ast.ScalarString:
		if _, quote := quoted(v.Value); quote == 0 {
			return arrayKey{text: string(v.Value), known: true} // "$a[key]"
		}
		text, exact := literalText(v)
		if !signed || !exact {
			return arrayKey{text: text, known: exact}
		}
		value, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil {
			return arrayKey{}
		}
		number = value
	case *ast.ScalarLnumber:
		value, err := strconv.ParseInt(string(v.Value), 0, 0)
		if err != nil {
			return arrayKey{}
		}
		number = int(value)
	case *ast.ScalarDnumber:
		value, err := strconv.ParseFloat(string(v.Value), 64)
		if err != nil || value >= 1<<63 {
			return arrayKey{}
		}
		number = int(value)
	case *ast.ExprConstFetch:
		switch calleeName(v.Const) {
		case "true":
			number = 1
		case "false":
			number = 0
		case "null":
			if !signed {
				return arrayKey{known: true}
			}
		default:
			return arrayKey{}
		}
	default:
		return arrayKey{}
	}
	if negative {
		number = -number
	}
	return arrayKey{text: strconv.Itoa(number), known: true}
}

// PHP converts only canonical decimal strings to integer keys.
func arrayIndex(text string) (int, bool) {
	if len(text) > 20 {
		return 0, false
	}
	n, err := strconv.Atoi(text)
	return n, err == nil && strconv.Itoa(n) == text
}

// Actual arrays exclude plain views. Stop at two because only a
// single array can determine the names of unpacked arguments.
func (g *pathGraph) actualArrays(node int32) (site arraySite, count int) {
	for m := g.nodes[node].firstSite; m != 0 && g.step(); m = g.memberships[m-1].next {
		candidate := g.sites[g.memberships[m-1].site]
		if candidate.plainOnly {
			continue
		}
		site = candidate
		count++
		if count == 2 {
			break
		}
	}
	return site, count
}

// A copy of an overwritten array still contributes to plain path proofs.
// Project its elements as well, so an indexed read cannot recover stale
// decoder inputs. Element memberships are queued by solve, even on cycles.
func (g *pathGraph) plainSite(id int32) int32 {
	src := g.sites[id]
	if src.plainOnly {
		return id
	}
	if known, ok := g.texts.plainSites[id]; ok {
		return known
	}
	if !g.reserve(1 + len(src.keyed) + len(src.numbers)) {
		return 0
	}
	dst := g.site(0, 0)
	if g.err != nil {
		return 0
	}
	g.texts.plainSites[id] = dst
	out := arraySite{plainOnly: true, unordered: src.unordered}
	if id == g.serverSite {
		// Server keys are resolved on demand in passElement.
		g.sites[dst] = out
		return dst
	}
	if src.unpacked != 0 {
		out.unpacked = g.withoutText(src.unpacked)
	} else if view := src.projection; view != nil {
		// spread flattens projections, so this is at most one level.
		base := g.plainSite(view.site)
		out.projection = &spreadView{base, view.offset}
		out.any, out.unkeyed = g.sites[base].any, g.sites[base].unkeyed
	} else {
		out.any, out.unkeyed = g.withoutText(src.any), g.withoutText(src.unkeyed)
		if src.numeric != 0 {
			out.numeric = g.withoutText(src.numeric)
		}
		out.keyed = make(map[string]int32, len(src.keyed))
		for _, n := range src.numbers {
			if g.err != nil {
				return 0
			}
			out.numbers = append(out.numbers, g.withoutText(n))
		}
		for key, n := range src.keyed {
			if !g.work(1 + len(key)/64) {
				return 0
			}
			if i, ok := slices.BinarySearch(src.numbers, n); ok {
				out.keyed[key] = out.numbers[i]
			} else {
				out.keyed[key] = g.withoutText(n)
			}
		}
		if layout, ok := g.layouts[id]; ok {
			if !g.reserve(len(layout)) {
				return 0
			}
			copy := slices.Clone(layout)
			for i, part := range copy {
				if g.err != nil {
					return 0
				}
				copy[i].value = g.withoutText(part.value)
			}
			g.layouts[dst] = copy
		}
	}
	g.sites[dst] = out
	return dst
}
