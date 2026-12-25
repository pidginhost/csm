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
				g.advanceSpread(&cursor, item.Val, scope)
				continue
			}
			key := cursor.key(g, item)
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
				if ref {
					g.assignTasks = append(g.assignTasks, assignTask{item.Val, scope, element})
				} else {
					work = append(work, task{item.Val, element})
				}
			}
		}
	}
}

// Only a unique literal definition fixes how many numeric positions an
// unpack occupies. Never infer a length from the sites seen so far.
func (g *pathGraph) advanceSpread(c *arrayCursor, expr ast.Vertex, scope *frame) {
	if c.unknown {
		return
	}
	literal := g.spreadLiteral(expr, scope)
	if literal == nil {
		c.unknown = true
		return
	}
	size, known := g.counts[literal]
	if !known {
		var inner arrayCursor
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
		g.counts[literal] = size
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

func (g *pathGraph) array(node int32, items []ast.Vertex, scope *frame) int32 {
	site, shifted := g.arrayValues(node, items, scope, false)
	if shifted && g.err == nil {
		// PHP before 8.3 started implicit keys at zero even after a
		// negative key. Keep those plain proofs for older installations.
		g.arrayValues(node, items, scope, true)
	}
	return site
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
	var last map[string]ast.Vertex
	if g.texts.on && !legacy {
		for _, n := range items {
			if !g.step() {
				return 0, false
			}
			if item, ok := n.(*ast.ExprArrayItem); ok && item.Key != nil {
				if key := g.keyOf(item.Key); key.known {
					if last == nil {
						last = map[string]ast.Vertex{}
					}
					last[key.text] = item.Val
				}
			}
		}
	}
	cursor := arrayCursor{indexed: legacy}
	shifted := false
	// A projection alone loses which elements belong to each alternative
	// of a spread. Keep the insertion order for argument unpacking.
	var layout []unpackPart
	var spread bool
	for _, n := range items {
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
			if !spread && !g.sites[site].unordered {
				if !g.reserve(len(items)) {
					return 0, false
				}
				layout = make([]unpackPart, 0, len(items))
				for _, number := range g.sites[site].numbers {
					layout = append(layout, unpackPart{value: number})
				}
			}
			spread = true
			if layout != nil {
				layout = append(layout, unpackPart{value: value, spread: true})
			}
			offset := int32(-1)
			if !cursor.unknown && cursor.next >= 0 && cursor.next <= MaxSourceBytes {
				offset = int32(cursor.next) // #nosec G115 -- nonnegative and bounded by MaxSourceBytes
			}
			g.link(value, pathLink{kind: linkSpread, to: node, other: offset})
			g.sites[site].unordered = true
			g.advanceSpread(&cursor, item.Val, scope)
			continue
		}
		key := cursor.key(g, item)
		numbers := len(g.sites[site].numbers)
		final := last[key.text]
		replaced := key.known && final != nil && final != item.Val
		if replaced {
			// Preserve the original relation for ordinary path reads.
			value = g.withoutText(value)
		}
		g.store(site, key, value)
		if replaced {
			g.texts.withheld = append(g.texts.withheld, g.sites[site].keyed[key.text])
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
	if spread {
		g.layouts[site] = layout
	}
	return site, shifted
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
