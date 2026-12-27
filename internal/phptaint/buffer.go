package phptaint

import (
	"slices"

	"github.com/VKCOM/php-parser/pkg/ast"
)

var bufferReads = map[string]bool{"ob_get_clean": true, "ob_get_contents": true, "ob_get_flush": true}

// bufferedResponses grades reads of the output buffer that can hold a
// response. curl_exec prints the response unless told to return it, and code
// that ignores the result has no other use for it. readfile always prints.
//
// shortcut: buffers ended or started in between are not told apart, revisit
// if clean code is reported for it.
func (p *filePaths) bufferedResponses(all *scopeFacts, resolved *resolvedPaths) {
	var printed, reads []ast.Vertex
	var grades []grade
	for _, n := range all.discarded {
		if call, ok := n.(*ast.ExprFunctionCall); ok && calleeName(p.calls.resolve(call).Function) == "curl_exec" {
			printed = append(printed, n)
			grades = append(grades, directGrade(ConfidenceHigh, BasisAlwaysRemote))
		}
	}
	for _, call := range all.callNodes {
		if resolved := p.calls.resolve(call); calleeName(resolved.Function) == "readfile" {
			if g, ok := pathGrade(resolved.Args); ok {
				printed = append(printed, call)
				grades = append(grades, g)
			}
		}
	}
	if len(printed) == 0 {
		return
	}
	for _, call := range all.callNodes {
		if bufferReads[calleeName(p.calls.resolve(call).Function)] {
			reads = append(reads, call)
		}
	}
	type output struct {
		start int
		grade gradeSet
	}
	outputs := map[ast.Vertex][]output{}
	for i, scope := range p.tree.scopesOf(printed) {
		if span, ok := spanOf(printed[i]); ok {
			outputs[scope] = append(outputs[scope], output{span.start, setOf(grades[i])})
		}
	}
	// Each entry then holds what was printed up to that point.
	for _, printed := range outputs {
		slices.SortFunc(printed, func(a, b output) int { return a.start - b.start })
		for i := 1; i < len(printed); i++ {
			printed[i].grade.add(printed[i-1].grade)
		}
	}
	for i, scope := range p.tree.scopesOf(reads) {
		span, ok := spanOf(reads[i])
		printed := outputs[scope]
		before, _ := slices.BinarySearchFunc(printed, span.start, func(o output, at int) int { return o.start - at })
		if !ok || before == 0 {
			continue
		}
		if resolved.returned == nil {
			resolved.returned = fetchGrades{}
		}
		if resolved.executed == nil {
			resolved.executed = fetchGrades{}
		}
		resolved.returned.raise(span, printed[before-1].grade)
	}
}
