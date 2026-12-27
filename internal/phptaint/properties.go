package phptaint

import (
	"strings"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// Property names are case-sensitive, unlike method names.
func propertyName(n ast.Vertex) string {
	if id, ok := n.(*ast.Identifier); ok {
		return string(id.Value)
	}
	return ""
}

// An access with N segments has N property nodes. Rendering the key of each
// one separately would copy every prefix and retain quadratic space. Intern
// only paths that a write can produce, then match the reads one segment at
// a time. A prefix can itself be a write, so keep every matching node.
func (f *scopeFacts) propertyKeys() map[ast.Vertex]string {
	if f.properties != nil || len(f.propNodes) == 0 {
		return f.properties
	}
	type edge struct {
		parent int
		part   string
	}
	paths := map[edge]int{}
	names := map[int]string{}
	add := func(name string) {
		array, path, ok := strings.Cut(name, "->")
		if !ok {
			return
		}
		// What one superglobal holds can be read through another.
		if superglobals[array] {
			name = "GLOBALS->" + path
		}
		id := 0
		for part := range strings.SplitSeq(name, "->") {
			e := edge{id, part}
			if paths[e] == 0 {
				paths[e] = len(paths) + 1
			}
			id = paths[e]
		}
		names[id] = name
	}
	for _, n := range f.assigns {
		add(assignedTargetKey(n.Var))
	}
	for _, n := range f.references {
		add(assignedTargetKey(n.Var))
		add(assignedTargetKey(n.Expr))
	}
	for _, n := range append(f.outputs(), f.compounds...) {
		add(assignedTargetKey(n.target))
	}
	for _, b := range f.bindings() {
		for _, t := range b.targets() {
			add(t.name)
		}
		add(assignedTargetKey(b.key))
		add(assignedTargetKey(b.expr))
	}
	keys := map[ast.Vertex]string{}
	if len(paths) == 0 {
		return keys
	}

	// The traverser visits the outside first. In reverse order each base
	// already has an ID, even with array indexes between the properties.
	type access struct {
		id    int
		array string // the superglobal it starts from
	}
	accesses := map[ast.Vertex]access{}
	own := map[access]string{}
	for i := len(f.propNodes) - 1; i >= 0; i-- {
		n := f.propNodes[i]
		base, prop, _ := propertyFetchParts(n)
		base = accessBase(base)
		at := accesses[base]
		if v, ok := base.(*ast.ExprVariable); ok {
			name := varName(v.Name)
			if superglobals[name] {
				name, at.array = "GLOBALS", f.entryOf(v).array
			}
			at.id = paths[edge{0, name}]
		}
		if at.id == 0 {
			continue
		}
		at.id = paths[edge{at.id, propertyName(prop)}]
		if at.id == 0 {
			continue
		}
		accesses[n] = at
		key := names[at.id]
		if key != "" && at.array != "" {
			if own[at] == "" {
				own[at] = at.array + strings.TrimPrefix(key, "GLOBALS")
			}
			key = own[at]
		}
		if key != "" {
			keys[n] = key
		}
	}
	return keys
}

// Array indexes are transparent to the content analysis.
func accessBase(n ast.Vertex) ast.Vertex {
	for {
		switch v := n.(type) {
		case *ast.ExprBrackets:
			n = v.Expr
		case *ast.ExprArrayDimFetch:
			n = v.Var
		default:
			return n
		}
	}
}
