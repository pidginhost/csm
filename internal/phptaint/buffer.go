package phptaint

import "github.com/VKCOM/php-parser/pkg/ast"

var bufferReads = map[string]bool{"ob_get_clean": true, "ob_get_contents": true, "ob_get_flush": true}

// bufferedResponses grades reads of the output buffer that can hold a
// response. curl_exec prints the response unless told to return it, and code
// that ignores the result has no other use for it.
//
// shortcut: buffers ended or started in between are not told apart, revisit
// if clean code is reported for it.
func (p *filePaths) bufferedResponses(all *scopeFacts, resolved *resolvedPaths) {
	var printed, reads []ast.Vertex
	for _, n := range all.discarded {
		if call, ok := n.(*ast.ExprFunctionCall); ok && calleeName(p.calls.resolve(call).Function) == "curl_exec" {
			printed = append(printed, n)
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
	first := map[ast.Vertex]int{}
	for i, scope := range p.tree.scopesOf(printed) {
		span, ok := spanOf(printed[i])
		if start, seen := first[scope]; ok && (!seen || span.start < start) {
			first[scope] = span.start
		}
	}
	for i, scope := range p.tree.scopesOf(reads) {
		span, ok := spanOf(reads[i])
		if start, seen := first[scope]; ok && seen && start < span.start {
			if resolved.returned == nil {
				resolved.returned = fetchGrades{}
			}
			if resolved.executed == nil {
				resolved.executed = fetchGrades{}
			}
			resolved.returned.raise(span, setOf(directGrade(ConfidenceHigh, BasisAlwaysRemote)))
		}
	}
}
