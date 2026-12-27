package jstaint

import "testing"

const depthHelpers = `;function box(v){return {k:v};}function same(v){return v;}` +
	`function list(v){return [v];}function outer(v){return {q:box(v)};}` +
	`function node(t,c){var x={};x.t=t;x.c=c;return x;}` +
	`function send(a,b){fetch("/c?"+a.k);}function put(o,v){o.k=v;}` +
	`class Sender{constructor(a){fetch("/c?"+a.k);}}`

func TestDepth_KeyThroughSeveralHelpersIsReported(t *testing.T) {
	cases := map[string]string{}
	for name, body := range map[string]string{
		"argument":            `send(box(e.key));`,
		"arguments":           `send(box(e.key),box("x"));`,
		"arguments in turn":   `send(box("x"),box(e.key));send(box(e.key),box("x"));`,
		"constructor":         `new Sender(box(e.key),box("x"));`,
		"element":             `var l=[box(e.key),box("x")];send(l[0]);`,
		"filled by a helper":  `var o={};put(o,e.key);send(o);`,
		"returned twice":      `fetch("/c?"+same(same(e.key)));`,
		"returned often":      `fetch("/c?"+same(same(same(same(same(e.key))))));`,
		"wrapped twice":       `fetch("/c",{method:"POST",body:JSON.stringify(box(box(e.key)))});`,
		"wrapped again":       `var r=box(e.key);r=box(r);navigator.sendBeacon("/c",JSON.stringify(r));`,
		"tree":                `navigator.sendBeacon("/c",JSON.stringify(node("a",node("b",e.key))));`,
		"text in a tree":      `var r=node("k",e.key);navigator.sendBeacon("/c",JSON.stringify(node("d",JSON.stringify(r))));`,
		"list as text":        `fetch("/c?"+list(list(e.key).join("")).join(""));`,
		"called before":       `var o=box(e.key);fetch("/c",{body:JSON.stringify(box(outer(e.key)))});`,
		"next to it":          `send(box(e.key));fetch("/d?"+e.key);`,
		"same sink":           `send(box(e.key));send({k:e.key});`,
		"name leads to clean": `var act={a:function(v){fetch("/c?"+v);},b:function(v){}},n="b";act[n](e.key);send(box(e.key));`,
	} {
		cases[name] = body + `}` + depthHelpers + `;function rest(){`
	}
	detectsKey(t, cases)
}

func TestDepth_KeyThatIsNotSentStaysClean(t *testing.T) {
	cases := map[string]string{}
	for name, body := range map[string]string{
		"other argument": `send(box("x"),box(e.key));`,
		"kept":           `var o=same(same(e.key));if(o==="Enter")send(box("x"));`,
		"overwritten":    `var o=box(e.key);o.k="x";send(o);`,
		"shortcut":       `if(same(same(e.key))==="s"){fetch("/save");}`,
	} {
		cases[name] = body + `}` + depthHelpers + `;function rest(){`
	}
	ignoresKey(t, cases)
}
