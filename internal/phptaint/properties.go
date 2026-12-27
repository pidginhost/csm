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
		if !strings.Contains(name, "->") {
			return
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
	ids := make(map[ast.Vertex]int)
	for i := len(f.propNodes) - 1; i >= 0; i-- {
		n := f.propNodes[i]
		base, prop, _ := propertyFetchParts(n)
		base = accessBase(base)
		id := ids[base]
		if v, ok := base.(*ast.ExprVariable); ok {
			name := varName(v.Name)
			if entry, known := f.entries[v]; known {
				name = entry.name()
			}
			id = paths[edge{0, name}]
		}
		if id == 0 {
			continue
		}
		id = paths[edge{id, propertyName(prop)}]
		if id != 0 {
			ids[n] = id
			if key := names[id]; key != "" {
				keys[n] = key
			}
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
