package jstaint

import "testing"

func TestObjectWithoutPrototypeKeepsKey(t *testing.T) {
	const send = `fetch("/"+o.__proto__)};`
	firstResult(t, `document.onkeydown=e=>{var o={__proto__:null};o.__proto__=e.key;`+send)
	// The write must not hide what a later one makes the object inherit.
	firstResult(t, `document.onkeydown=e=>{var o={};o.__proto__=e.key;o.__proto__={k:e.key};fetch("/"+o.k)};`)
	if got := Analyze(t.Context(), []byte(`document.onkeydown=e=>{var o={k:e.key};o.__proto__="x";`+send)); len(got.Results) != 0 {
		t.Fatalf("harmless prototype write: %+v", got)
	}
}

func TestFillWithSpreadArguments(t *testing.T) {
	firstResult(t, `document.onkeydown=e=>{var a=[e.key];a.fill(...[0,5]);fetch("/"+a[0])};`)
	firstResult(t, `document.onkeydown=e=>{var a=[0];a.fill(...[e.key]);fetch("/"+a[0])};`)
	if got := Analyze(t.Context(), []byte(`document.onkeydown=e=>{var a=[e.key];a.fill(0);fetch("/"+a[0])};`)); len(got.Results) != 0 {
		t.Fatalf("array filled with a constant: %+v", got)
	}
}

func TestAssignKeepsObjectsAcrossGetters(t *testing.T) {
	firstResult(t, `function mk(){return {}}document.onkeydown=e=>{var t=mk();Object.assign(t,{get a(){mk();return 1}},{b:e.key});fetch("/"+t.b)};`)
	firstResult(t, `function mk(v){return {v:v}}document.onkeydown=e=>{var t=mk(1);Object.assign(t,{get a(){mk(2);return 1}},mk(e.key));fetch("/"+t.v)};`)
}

func TestGettersOfSentObjects(t *testing.T) {
	for _, src := range []string{
		`fetch("/",{method:"POST",get body(){return e.key}})`,
		`fetch("/",{method:"POST",get headers(){return {k:e.key}}})`,
	} {
		firstResult(t, `document.onkeydown=e=>{`+src+`};`)
	}
	for _, src := range []string{
		`fetch("/",{method:"POST",headers:{get k(){return e.key}}})`,
		`fetch("/",{method:"POST",body:JSON.stringify(o)})`,
		`fetch("/",{method:"POST",body:JSON.stringify({a:[o]})})`,
		`fetch("/"+Object.values(o))`,
		`fetch("/"+Object.entries(o))`,
		`fetch("/"+new URLSearchParams(o))`,
	} {
		requireWorkLimit(t, Analyze(t.Context(), []byte(`document.onkeydown=e=>{var o={get k(){return e.key}};`+src+`};`)))
	}
	requireWorkLimit(t, Analyze(t.Context(), []byte(`document.onkeydown=e=>{var k=e.key;var o={get k(){return k}};fetch("/",{method:"POST",body:JSON.stringify(o)})};`)))
	// Without a key there is nothing to lose.
	got := Analyze(t.Context(), []byte(`document.onkeydown=()=>{var o={get k(){return 1}};fetch("/",{method:"POST",get body(){return JSON.stringify(o)}})};`))
	if got.Status != StatusAnalyzed || len(got.Results) != 0 {
		t.Fatalf("harmless getter: %+v", got)
	}
}
