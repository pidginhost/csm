package phptaint

import (
	"math"
	"strconv"
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// arrayCursor tracks the next implicit index until it depends on an
// unknown key or spread. List positions also count skipped entries.
type arrayCursor struct {
	next    int
	unknown bool
}

func (c *arrayCursor) key(item *ast.ExprArrayItem) arrayKey {
	if item.Key == nil && c.unknown {
		return arrayKey{appended: true}
	}
	key := arrayKey{text: strconv.Itoa(c.next), known: true}
	if item.Key != nil {
		key = keyOf(item.Key)
	}
	if !key.known {
		c.unknown = true
	} else if at, numeric := arrayIndex(key.text); numeric && at >= c.next {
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
			key := cursor.key(item)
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
	if v, ok := expr.(*ast.ExprVariable); ok {
		defs := g.index.variables[varKey{scope.decl, varName(v.Name)}]
		if _, param := g.parametersOf(scope.decl)[varName(v.Name)]; len(defs) == 1 && !param {
			d := g.index.definitions[defs[0]]
			if _, plain := d.target.(*ast.ExprVariable); plain && d.kind == defineAssign {
				expr = d.expr
			}
		}
	}
	literal, ok := expr.(*ast.ExprArray)
	if !ok {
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
			key := inner.key(item)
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
}

func (g *pathGraph) array(node int32, items []ast.Vertex, scope *frame) {
	site := g.site(g.node(relNone, 0), g.node(relNone, 0))
	g.member(node, site)
	var cursor arrayCursor
	for _, n := range items {
		if !g.step() {
			return
		}
		item, ok := n.(*ast.ExprArrayItem)
		if !ok || item.Val == nil {
			continue
		}
		value := g.expr(item.Val, scope)
		if item.EllipsisTkn != nil {
			offset := int32(-1)
			if !cursor.unknown && cursor.next <= MaxSourceBytes {
				offset = int32(cursor.next) // #nosec G115 -- nonnegative and bounded by MaxSourceBytes
			}
			g.link(value, pathLink{kind: linkSpread, to: node, other: offset})
			g.sites[site].unordered = true
			g.advanceSpread(&cursor, item.Val, scope)
			continue
		}
		g.store(site, cursor.key(item), value)
	}
}

// arrayKey is an exact PHP array key, an append, or a dynamic key.
type arrayKey struct {
	text            string
	known, appended bool
}

func keyOf(n ast.Vertex) arrayKey {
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
		if len(v.Value) > 0 && v.Value[0] != '\'' && v.Value[0] != '"' {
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
