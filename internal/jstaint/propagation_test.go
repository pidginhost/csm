package jstaint

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestCopiedProperties(t *testing.T) {
	for name, body := range map[string]string{
		"read getter":          `var a={get k(){return this.x},x:e.key};fetch(a.k);`,
		"wild getter effect":   `var a={get [n](){fetch(e.key)}};var b={...a};`,
		"accessor pair":        `var a={get k(){return e.key},set k(v){}};fetch({...a}.k);`,
		"getter moves object":  `function box(k){return {k:k}}var a={get x(){return box("")}};fetch({first:box(e.key),...a}.first.k);`,
		"getter before getter": `function box(k){return {k:k}}var a={get x(){return box(e.key)},get y(){return box("")}};fetch({...a}.x.k);`,
		"computed getter data": `var a={get [n](){return e.key}};fetch({...a}.k);`,
		"computed data":        `var a={["__proto__"]:e.key};fetch("/c",{body:JSON.stringify({...a})});`,
		"shorthand":            `var __proto__=e.key;var a={__proto__};fetch({...a}.__proto__);`,
		"partial overwrite":    `var a={};if(flag)a.k="";fetch({[n]:e.key,...a}.k);`,
		"spread element":       `fetch({0:"",...e.key}[0]);`,
		"assign element":       `var a={0:""};Object.assign(a,e.key);fetch(a[0]);`,
		"merge element":        `var a=[];if(flag)a.push(e.key);else a[0]="";fetch(a[0]);`,
		"optional assign":      `var a={};if(flag)a.k="";var b=Object.assign({},a);var {k=e.key}=b;fetch(k);`,
		"deleted alias":        `var a={k:e.key},b=flag?a:unknown;delete b.k;fetch(a.k);`,
		"cached wildcard":      `var a={k:""};a[n]=e.key;var b={...a};delete b.k;b[n]=e.key;fetch(b.k);`,
		"sparse apply":         `function f(x,y){fetch(y);}f.apply(null,[,e.key]);`,
		"array fill":           `var a=[""];a.fill(e.key);fetch(a[0]);`,
		"fill holes":           `var a=new Array(3);a.fill(e.key);fetch(a[1]);`,
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, `document.onkeydown=function(e){`+body+`};`) })
	}
	mustNotDetect(t, `document.onkeydown=function(e){var a={__proto__:{k:e.key}};fetch(JSON.stringify({...a}));};`)
}

func TestUnfinishedCalls(t *testing.T) {
	for name, src := range map[string]string{
		"deep argument": deepArgument(maxKeyNesting),
		"class depth":   `class C0{constructor(v){fetch(v)}}` + classChain() + fmt.Sprintf("document.onkeydown=e=>new C%d(e.key);", maxClassDepth),
	} {
		t.Run(name, func(t *testing.T) { requireWorkLimit(t, Analyze(t.Context(), []byte(src))) })
	}
	firstResult(t, deepArgument(maxCallNesting+1))
}

// deepArgument sends a key that calls functions in between hand on.
func deepArgument(calls int) string {
	var b strings.Builder
	for i := range calls {
		fmt.Fprintf(&b, "function f%d(x){f%d(x)}", i, i+1)
	}
	return b.String() + fmt.Sprintf("function f%d(x){fetch(x)}document.onkeydown=e=>f0(e.key);", calls)
}

func classChain() string {
	var b strings.Builder
	for i := range maxClassDepth {
		fmt.Fprintf(&b, "class C%d extends C%d{}", i+1, i)
	}
	return b.String()
}

func TestBoundedRepeatedValues(t *testing.T) {
	var chain strings.Builder
	chain.WriteString("var x0=e.key;")
	for i := range 1600 {
		fmt.Fprintf(&chain, "var x%d=x%d;", i+1, i)
	}
	for name, body := range map[string]string{
		"evidence":        chain.String() + strings.Repeat("fetch(x1600);", 2700),
		"patterns":        "function f(" + strings.Repeat("{},", 650) + "x){fetch(x);}f(" + strings.Repeat("0,", 650) + "e.key);",
		"array receivers": "var a=[];" + strings.Repeat("if(flag)a=[];", 300) + strings.Repeat("a.join();", 30) + "fetch(e.key);",
		"receivers":       "var a={};" + strings.Repeat("if(flag)a={x:{}};", 280) + strings.Repeat("a.x;", 40) + "fetch(e.key);",
		"moved elements":  "var a=[" + strings.Repeat("{},", 2400) + "];a.reverse();fetch(e.key);",
		"source cap":      "var x='';" + strings.Repeat("x+=e.key;", 12000) + "fetch(x);",
	} {
		t.Run(name, func(t *testing.T) {
			src := []byte("document.onkeydown=function(e){" + body + "};")
			var start, end runtime.MemStats
			runtime.ReadMemStats(&start)
			r := Analyze(t.Context(), src)
			runtime.ReadMemStats(&end)
			if r.Status != StatusAnalyzed || len(r.Results) == 0 {
				t.Fatalf("missing flow: %+v", r)
			}
			if mb := (end.TotalAlloc - start.TotalAlloc) >> 20; mb > 100 {
				t.Errorf("%d MiB allocated", mb)
			}
		})
	}
}

func TestSettledSingleton(t *testing.T) {
	mustNotDetect(t, `document.onkeydown=e=>Promise.resolve({k:e.key}).then(o=>{o.k="";fetch(o.k)});`)
}

func TestLargeSparseArguments(t *testing.T) {
	requireWorkLimit(t, Analyze(t.Context(), []byte(`document.onkeydown=e=>{let a=[];a[4294967294]=e.key;fetch.apply(null,a)};`)))
}

func TestRepeatedFunctionSets(t *testing.T) {
	src := strings.Repeat("f=function(){};", 1300) + "var o={};" + strings.Repeat("o.m=f;", 1800) + "document.onkeydown=e=>fetch(e.key);"
	var start, end runtime.MemStats
	runtime.ReadMemStats(&start)
	firstResult(t, src)
	runtime.ReadMemStats(&end)
	if mb := (end.TotalAlloc - start.TotalAlloc) >> 20; mb > 100 {
		t.Errorf("%d MiB allocated", mb)
	}
}

func TestNestedFieldInitializers(t *testing.T) {
	var b strings.Builder
	b.WriteString("class C0{x=1}")
	for i := range maxClassDepth {
		fmt.Fprintf(&b, "class C%d{x=new C%d()}", i+1, i)
	}
	fmt.Fprintf(&b, "new C%d();/*keydown fetch*/", maxClassDepth)
	requireWorkLimit(t, Analyze(t.Context(), []byte(b.String())))
}

func TestMethodProperties(t *testing.T) {
	t.Run("other method", func(t *testing.T) {
		mustNotDetect(t, `document.onkeydown=e=>{let o={send(v){fetch(v)},show(v){}};o.show(e.key)};`)
	})
	t.Run("computed getter", func(t *testing.T) { firstResult(t, `document.onkeydown=e=>{let o={get [fetch(e.key)](){return 1}}};`) })
	t.Run("copied getter", func(t *testing.T) {
		firstResult(t, `document.onkeydown=e=>{let o={get k(){return e.key}};fetch({...o}.k)};`)
	})
	t.Run("unread getter", func(t *testing.T) { mustNotDetect(t, `document.onkeydown=e=>{let o={get k(){fetch(e.key)}}};`) })
}

func TestWideDispatcher(t *testing.T) {
	var b strings.Builder
	b.WriteString("var o={")
	for i := range 1600 {
		fmt.Fprintf(&b, "m%d(){},", i)
	}
	b.WriteString("};o[n];document.onkeydown=e=>fetch(e.key);")
	firstResult(t, b.String())
}

func TestDepthDropsNoHandlerSilently(t *testing.T) {
	// through hands d what a is given, over calls helpers in between.
	through := func(calls int) string {
		src := "function a(h){f1(h)}"
		for i := 1; i < calls; i++ {
			src += fmt.Sprintf("function f%d(h){f%d(h)}", i, i+1)
		}
		return src + fmt.Sprintf("function f%d(h){d(h)}", calls)
	}
	for name, src := range map[string]string{
		"handler":                 `function d(h){document.onkeydown=h}a(e=>fetch(e.key));`,
		"sender":                  `function d(h){document.onkeydown=e=>h(e.key)}a(x=>fetch(x));`,
		"browser sender":          `function d(h){document.onkeydown=e=>h(e.key)}a(fetch);`,
		"held sender":             `function d(h){document.onkeydown=e=>h.s(e.key)}a({s:x=>fetch(x)});`,
		"fallback handler":        `function d(h){document.onkeydown=h||function(){}}a(e=>fetch(e.key));`,
		"fallback handler helper": `function g(e){fetch(e.key)}function d(h){document.onkeydown=h||function(){}}a(e=>g(e));`,
		"handler object":          `function d(h){addEventListener("keydown",{handleEvent:h})}a(e=>fetch(e.key));`,
		"handler object helper":   `function g(e){fetch(e.key)}function d(h){addEventListener("keydown",{handleEvent:h||function(){}})}a(e=>g(e));`,
		"fallback sender":         `function d(h){document.onkeydown=e=>(h||function(){})(e.key)}a(x=>fetch(x));`,
		"fallback event sender":   `function g(e){fetch(e.key)}function d(h){document.onkeydown=e=>(h||function(){})(e)}a(e=>g(e));`,
		"stored sender":           `var o={s(){}};function d(h){o.s=h||o.s}a(x=>fetch(x));document.onkeydown=e=>o.s(e.key);`,
		"stored handler":          `var o={s(){}};function d(h){o.s=h||o.s;document.onkeydown=o.s}a(e=>fetch(e.key));`,
		"destructured handler":    `function g(e){fetch(e.key)}function d({x}){document.onkeydown=x||function(){}}a({x:e=>g(e)});`,
	} {
		t.Run(name, func(t *testing.T) {
			firstResult(t, through(3)+src)
			requireWorkLimit(t, Analyze(t.Context(), []byte(through(maxKeyNesting)+src)))
		})
	}
	firstResult(t, through(3)+`function d(h){document.onkeydown=h.s}a({s:e=>fetch(e.key)});`)
	// What an object holds counts as well, however deep.
	for name, src := range map[string]string{
		"nested sender":      `function d(h){document.onkeydown=e=>h.x.y(e.key)}a({x:{y:v=>fetch(v)}});`,
		"nested key":         `function d(h){fetch(h.x.k)}document.onkeydown=e=>a({x:{k:e.key}});`,
		"getter":             `function d(h){fetch(h.k)}document.onkeydown=e=>{var k=e.key;a({get k(){return k}})};`,
		"inherited key":      `function d(h){fetch(h.k)}document.onkeydown=e=>a({__proto__:{k:e.key}});`,
		"key on function":    `function d(h){fetch(h.k)}document.onkeydown=e=>{var g=function(){};g.k=e.key;a(g)};`,
		"sender on function": `function g(){}g.s=v=>fetch(v);function d(h){document.onkeydown=e=>h.s(e.key)}a(g);`,
	} {
		t.Run(name, func(t *testing.T) {
			firstResult(t, through(3)+src)
			requireWorkLimit(t, Analyze(t.Context(), []byte(through(maxKeyNesting)+src)))
		})
	}
	// The receiver can hold them as well.
	const callsMethod = `function d(o){o.d()}a(o);`
	for name, src := range map[string]string{
		"own sender":   `var o={s:x=>fetch(x),d(){document.onkeydown=e=>this.s(e.key)}};`,
		"own handler":  `function g(e){fetch(e.key)}var o={h:e=>g(e),d(){document.onkeydown=this.h||function(){}}};`,
		"unknown name": `var o={[n]:x=>fetch(x),d(){document.onkeydown=e=>this[n](e.key)}};`,
	} {
		t.Run(name, func(t *testing.T) {
			firstResult(t, src+through(3)+callsMethod)
			requireWorkLimit(t, Analyze(t.Context(), []byte(src+through(maxKeyNesting)+callsMethod)))
		})
	}
}

func TestCappedSourcesConverge(t *testing.T) {
	all := taintSet{}
	for id := 2*maxValueSources - 1; id >= 0; id-- {
		all = mergeTaint(all, taintSet{id: nil})
	}
	for id := range maxValueSources {
		if _, ok := all[id]; !ok {
			t.Fatalf("missing source %d", id)
		}
	}
	if len(all) != maxValueSources || !taintEqual(all, mergeTaint(all, taintSet{maxValueSources: nil})) {
		t.Fatal("unstable source set")
	}
	firstResult(t, `document.onkeydown=e=>{let v="";while(flag){`+strings.Repeat("v+=e.key;", 2*maxValueSources)+`}fetch(v)};`)
}

func TestDefinitePropertyOverwrites(t *testing.T) {
	for name, body := range map[string]string{
		"fill":        `let a=[e.key];a.fill("");fetch(a[0]);`,
		"assigned":    `let a={[n]:e.key,k:""};let b=Object.assign({},a);fetch(b.k);`,
		"getter copy": `let a={x:"",get k(){return this.x}};let b={...a};a.x=e.key;fetch(b.k);`,
		"array copy":  `let a=[""];a.push(e.key);fetch({...a}[0]);`,
	} {
		t.Run(name, func(t *testing.T) { mustNotDetect(t, "document.onkeydown=e=>{"+body+"};") })
	}
}
