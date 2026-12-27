package jstaint

import "testing"

const depthHelpers = `;function box(v){return {k:v};}function same(v){return v;}` +
	`function send(a,b){fetch("/c?"+a.k);}function put(o,v){o.k=v;}` +
	`class Sender{constructor(a){fetch("/c?"+a.k);}}`

// A key that needs more calls than are followed is not reported, but the file is
// not clean.
func TestDepth_KeyThroughTwoHelpersIsNotClean(t *testing.T) {
	for name, body := range map[string]string{
		"argument":           `send(box(e.key));`,
		"arguments":          `send(box(e.key),box("x"));`,
		"arguments in turn":  `send(box("x"),box(e.key));send(box(e.key),box("x"));`,
		"constructor":        `new Sender(box(e.key),box("x"));`,
		"element":            `var l=[box(e.key),box("x")];send(l[0]);`,
		"filled by a helper": `var o={};put(o,e.key);send(o);`,
		"returned twice":     `fetch("/c?"+same(same(e.key)));`,
	} {
		t.Run(name, func(t *testing.T) {
			mustBeUnclear(t, `document.onkeydown=function(e){`+body+`}`+depthHelpers)
		})
	}
}

func TestDepth_CompleteLeakIsStillReported(t *testing.T) {
	detectsKey(t, map[string]string{
		"next to it": `send(box(e.key));fetch("/d?"+e.key);}` + depthHelpers + `;function rest(){`,
		"same sink":  `send(box(e.key));send({k:e.key});}` + depthHelpers + `;function rest(){`,
	})
}

func TestDepth_KeyThatIsNotSentStaysClean(t *testing.T) {
	for name, body := range map[string]string{
		"other argument": `send(box("x"),box(e.key));`,
		"kept":           `var o=same(same(e.key));if(o==="Enter")send(box("x"));`,
		"overwritten":    `var o=box(e.key);o.k="x";send(o);`,
		"shortcut":       `if(same(same(e.key))==="s"){fetch("/save");}`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(`document.onkeydown=function(e){`+body+`}`+depthHelpers))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Fatalf("got %v (%s) with %+v, want a clean file", got.Status, got.Reason, got.Results)
			}
		})
	}
}

// A leak without names that only a deeper call explains with them is unclear, as
// it is when nothing explains it.
func TestDepth_NameThatLeadsDeeperIsUnclear(t *testing.T) {
	mustBeUnclear(t, `var act={a:function(v){fetch("/c?"+v);},b:function(v){}},n="b";`+
		`document.onkeydown=function(e){act[n](e.key);send(box(e.key));}`+depthHelpers)
}
