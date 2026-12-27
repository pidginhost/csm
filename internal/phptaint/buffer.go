package phptaint

import (
	"slices"

	"github.com/VKCOM/php-parser/pkg/ast"
)

var bufferReads = map[string]bool{"ob_get_clean": true, "ob_get_contents": true, "ob_get_flush": true}

type bufferEvent struct {
	span nodeSpan
	name string
}

// Output stays in its own scope. As before, intervening changes of buffer
// are not modeled. A call prints only after its arguments have run.
type outputBuffers map[ast.Vertex][]bufferEvent

func (p *filePaths) indexBuffers(all *scopeFacts) outputBuffers {
	var nodes []ast.Vertex
	for _, call := range all.callNodes {
		name := calleeName(call.Function)
		if bufferReads[name] || name == "readfile" {
			nodes = append(nodes, call)
		}
	}
	if len(nodes) == 0 {
		return nil
	}
	for _, n := range all.discarded {
		if call, ok := n.(*ast.ExprFunctionCall); ok && calleeName(p.calls.resolve(call).Function) == "curl_exec" {
			nodes = append(nodes, p.calls.resolve(call))
		}
	}
	buffers := outputBuffers{}
	for i, scope := range p.tree.scopesOf(nodes) {
		call := nodes[i].(*ast.ExprFunctionCall)
		if span, ok := spanOf(call); ok {
			buffers[scope] = append(buffers[scope], bufferEvent{span, calleeName(call.Function)})
		}
	}
	for _, events := range buffers {
		slices.SortFunc(events, func(a, b bufferEvent) int { return a.span.end - b.span.end })
	}
	return buffers
}

// Keep the source order when spending the path resolver's shared budget.
func (p *filePaths) appendBufferedFetches(fetches []*ast.ExprFunctionCall, all *scopeFacts) []*ast.ExprFunctionCall {
	if len(all.sinks) == 0 || !all.calls["readfile"] {
		return fetches
	}
	needed := map[nodeSpan]bool{}
	for _, events := range p.buffers {
		read := false
		for _, event := range slices.Backward(events) {
			if bufferReads[event.name] {
				read = true
			}
			if read && event.name == "readfile" {
				needed[event.span] = true
			}
		}
	}
	for _, call := range all.callNodes {
		span, ok := spanOf(call)
		if !ok || !needed[span] {
			continue
		}
		path, certain := boundArg(call.Args, 0, "filename")
		if certain && argLocality(path[0]) != localityRemote {
			if text, plain := literalText(path[0]); !plain || hasRemoteScheme(text) {
				fetches = append(fetches, call)
			}
		}
	}
	return fetches
}

// Only reads of the buffer consume the printed bytes. Walking backwards
// avoids building a separate edge for every pair of prints and reads.
func (buffers outputBuffers) trace(scope ast.Vertex, found map[nodeSpan]reach) {
	var later reach
	for _, event := range slices.Backward(buffers[scope]) {
		if bufferReads[event.name] {
			later |= found[event.span]
		} else if event.name == "readfile" && later != 0 {
			found[event.span] |= later
		}
	}
}

// Move path proofs off readfile's byte count and onto later buffer reads.
// Caller-specific proofs must stay separate from a helper's return summary.
func (p *filePaths) bufferedResponses(resolved *resolvedPaths) {
	for _, events := range p.buffers {
		var returned, executed gradeSet
		for _, event := range events {
			span := event.span
			switch event.name {
			case "curl_exec":
				returned.add(setOf(directGrade(ConfidenceHigh, BasisAlwaysRemote)))
			case "readfile":
				if g, ok := pathGrade(p.calls.functions[span].Args); ok {
					returned.add(setOf(g))
				}
				returned.add(resolved.returned[span])
				executed.add(resolved.executed[span])
				delete(resolved.returned, span)
				delete(resolved.executed, span)
			default:
				if returned.isEmpty() && executed.isEmpty() {
					continue
				}
				if resolved.returned == nil {
					resolved.returned = fetchGrades{}
					resolved.executed = fetchGrades{}
				}
				resolved.returned.raise(span, returned)
				resolved.executed.raise(span, executed)
			}
		}
	}
}
