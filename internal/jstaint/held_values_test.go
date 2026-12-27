package jstaint

import (
	"fmt"
	"strings"
	"testing"
)

func forwardCalls(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "function f%d(x){f%d(x)}", i, i+1)
	}
	fmt.Fprintf(&b, "function f%d(x){deliver(x)}", n)
	return b.String()
}

func TestDepthHeldValues(t *testing.T) {
	for name, src := range map[string]string{
		"closure":            "var send=fetch;function deliver(h){document.onkeydown=e=>h(e.key)}f0(k=>send(k));",
		"wrapped closure":    "var send=fetch,h=k=>send(k);function deliver(f){document.onkeydown=e=>f(e.key)}f0(k=>h(k));",
		"captured parameter": "function make(s){return k=>s(k)}function deliver(h){document.onkeydown=e=>h(e.key)}f0(make(fetch));",
		"bound key":          "function read(){return this}function deliver(h){fetch(h())}document.onkeydown=e=>f0(read.bind(e.key));",
		"captured key":       "function deliver(h){fetch(h())}document.onkeydown=e=>{let k=e.key;f0(()=>k)};",
		"bound receiver":     "function send(k){this.s(k)}function deliver(h){document.onkeydown=e=>h(e.key)}f0(send.bind({s:fetch}));",
		"function property":  "function cb(){}cb.s=fetch;function deliver(h){document.onkeydown=e=>h.s(e.key)}f0(cb);",
		"class getter":       "class Box{get s(){return fetch}}function deliver(h){document.onkeydown=e=>h.s(e.key)}f0(new Box());",
		"class method":       "var send=fetch;class Box{s(k){send(k)}}function deliver(h){document.onkeydown=e=>h.s(e.key)}f0(new Box());",
		"promise":            "function deliver(p){p.then(h=>document.onkeydown=e=>h(e.key))}f0(Promise.resolve(fetch));",
		"rejection":          "function deliver(p){p.catch(h=>document.onkeydown=e=>h(e.key))}f0(Promise.reject(fetch));",
	} {
		t.Run(name, func(t *testing.T) {
			firstResult(t, forwardCalls(maxCallNesting)+src)
			requireWorkLimit(t, Analyze(t.Context(), []byte(forwardCalls(maxKeyNesting)+src)))
		})
	}
}

func TestDepthHeldLimit(t *testing.T) {
	const prefix = "function deliver(x){}document.onkeydown=e=>{var v={};v.self=v;"
	const suffix = "f0(v);if(e.key)fetch('/');};"
	src := forwardCalls(maxKeyNesting) + prefix + strings.Repeat("v={v:v};", maxHeldObjects-1)
	mustNotDetect(t, src+suffix)
	requireWorkLimit(t, Analyze(t.Context(), []byte(src+"v={v:v};"+suffix)))
}

func TestUnsupportedHolders(t *testing.T) {
	for name, src := range map[string]string{
		"bound argument": "function send(s,k){s(k)}function deliver(h){document.onkeydown=e=>h(e.key)}f0(send.bind(null,fetch));",
		"map":            "function deliver(h){document.onkeydown=e=>h.get(1)(e.key)}f0(new Map([[1,fetch]]));",
		"map set":        "function deliver(h){document.onkeydown=e=>h.get(1)(e.key)}var m=new Map();m.set(1,fetch);f0(m);",
		"set":            "function deliver(h){document.onkeydown=e=>h.forEach(s=>s(e.key))}f0(new Set([fetch]));",
		"set add":        "function deliver(h){document.onkeydown=e=>h.forEach(s=>s(e.key))}var s=new Set();s.add(fetch);f0(s);",
		"promise all":    "function deliver(p){p.then(([h])=>document.onkeydown=e=>h(e.key))}f0(Promise.all([fetch]));",
	} {
		t.Run(name, func(t *testing.T) {
			requireWorkLimit(t, Analyze(t.Context(), []byte(forwardCalls(maxKeyNesting)+src)))
		})
	}
}

func TestSkippedConversions(t *testing.T) {
	for name, body := range map[string]string{
		"values":          "fetch(Object.values(o)[0])",
		"entries":         "fetch(Object.entries(o)[0][1])",
		"values callback": "Object.values(o).forEach(k=>fetch(k))",
		"rest":            "let {...r}=o;fetch('/')",
	} {
		t.Run(name, func(t *testing.T) {
			requireWorkLimit(t, Analyze(t.Context(), []byte("document.onkeydown=e=>{let o={get k(){fetch(e.key);return 1}};"+body+"};")))
		})
	}
}

func TestOptionAndPrototypeReads(t *testing.T) {
	for name, body := range map[string]string{
		"primitive prototype write": "let o={__proto__:{k:e.key}};o.__proto__='x';fetch(o.k)",
		"own proto overwrite":       "let o={['__proto__']:0};o.__proto__={k:e.key};fetch(o.__proto__.k)",
		"option":                    "fetch('/',{get method(){fetch(e.key);return 'GET'}})",
		"then sender":               "Promise.resolve(e.key).then(fetch)",
		"catch sender":              "Promise.reject(e.key).catch(fetch)",
		"later argument":            "let k='';fetch('/',{method:'POST',get body(){return k}},k=e.key)",
		"getter order":              "let k='';fetch('/',{get headers(){k=e.key;return {}},get referrer(){return '/'+k}})",
		"listener alias":            "let o={addEventListener:fetch};o.addEventListener(...[e.key,{}])",
		"promise alias":             "let o={then:fetch};o.then(...[e.key,()=>{}])",
		"spread options":            "fetch(...['/',{method:'POST',get body(){return e.key}}])",
		"spread fill":               "let a=[0];a.fill(...[e.key]);fetch(a[0].toUpperCase())",
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, "document.onkeydown=e=>{"+body+"};") })
	}
}

func TestRepeatedHeldSender(t *testing.T) {
	const prefix = "function add(x){install(x)}function install(x){document.onkeydown=e=>x.n.s(e.key)}"
	earlier := prefix + strings.Repeat("add({n:{s:()=>{}}});", 8)
	firstResult(t, earlier+"add({n:{s:fetch}});")
	firstResult(t, earlier+"add({n:{s:fetch},pack:["+strings.Repeat("{},", maxHeldObjects)+"]});")
}

func TestDepthCapturedReceiver(t *testing.T) {
	const src = "function make(){return k=>this.s(k)}function deliver(h){document.onkeydown=e=>h(e.key)}f0(make.call({s:fetch}));"
	firstResult(t, forwardCalls(maxCallNesting)+src)
	requireWorkLimit(t, Analyze(t.Context(), []byte(forwardCalls(maxKeyNesting)+src)))
}

func TestOwnPrototypeProperty(t *testing.T) {
	for name, body := range map[string]string{
		"finally no argument":      "Promise.resolve(e.key).finally(fetch)",
		"ignored catch argument":   "Promise.reject(e.key).catch(()=>{},fetch)",
		"definite own":             "let o={['__proto__']:0};o.__proto__={k:e.key};fetch(o.k)",
		"replaced own":             "let o={['__proto__']:e.key};o.__proto__='';fetch(o.__proto__)",
		"prototype not enumerable": "let o={__proto__:{k:e.key}};o.__proto__='x';fetch(JSON.stringify(o))",
		"spread fill index":        "let a=[0];a.fill(...['',e.key.length]);fetch(a[0])",
	} {
		t.Run(name, func(t *testing.T) { mustNotDetect(t, "document.onkeydown=e=>{"+body+"};") })
	}
}

func TestDepthUnsupportedClean(t *testing.T) {
	const prefix = "function deliver(x){}document.onkeydown=e=>{if(e.key)fetch('/')};"
	for _, expr := range []string{"new Map().set(1,2,fetch)", "new Set().add(1,fetch)", "new Map([[1,2]])", "new Set().add(1)", "Promise.all([1])", "(function(){}).bind(null,1)", "(()=>{})"} {
		mustNotDetect(t, forwardCalls(maxKeyNesting)+prefix+"f0("+expr+");")
	}
	mustNotDetect(t, prefix+"function read(){return this.s}read.call({s:fetch});new Set().add(read);")
	firstResult(t, "document.onkeydown=e=>{let m=new Map();m.set(1,e.key);fetch(e.key)};")
}

func TestCollectionRetainsReferences(t *testing.T) {
	const src = "function deliver(m){document.onkeydown=e=>m.get(1).s(e.key)}var o={},m=new Map();m.set(1,o);o.s=fetch;f0(m);"
	requireWorkLimit(t, Analyze(t.Context(), []byte(forwardCalls(maxKeyNesting)+src)))
}

func TestCollectionReads(t *testing.T) {
	for name, src := range map[string]string{
		"map receiver": "function send(k){this.s(k)}let m=new Map([[1,send.bind({s:fetch})]]);document.onkeydown=e=>m.get(1)(e.key);",
		"map socket":   "var m=new Map([[1,new WebSocket('wss://x.example/')]]);document.onkeydown=e=>m.get(1).send(e.key);",
		"later write":  "var o={},m=new Map();m.set(1,o);o.s=fetch;document.onkeydown=e=>m.get(1).s(e.key);",
		"map object":   "var m=new Map();m.set(1,{s:fetch});document.onkeydown=e=>m.get(1).s(e.key);",
		"map closure":  "var send=fetch,m=new Map();m.set(1,k=>send(k));document.onkeydown=e=>m.get(1)(e.key);",
		"set":          "document.onkeydown=e=>{let s=new Set([e.key]);s.forEach(k=>fetch(k))};",
		"map pair":     "document.onkeydown=e=>{let m=new Map([[1,e.key]]);fetch(m.get(1))};",
		"set sender":   "var s=new Set([k=>fetch(k)]);document.onkeydown=e=>s.forEach(h=>h(e.key));",
	} {
		t.Run(name, func(t *testing.T) { requireWorkLimit(t, Analyze(t.Context(), []byte(src))) })
	}
}

func TestGetterConsumers(t *testing.T) {
	for name, body := range map[string]string{
		"inherited index":  "fetch(Array.from({length:1,__proto__:{get 0(){return e.key}}})[0])",
		"inherited length": "fetch.apply(null,{__proto__:{get length(){fetch(e.key);return 1}}})",
		"array from":       "fetch(Array.from({length:1,get 0(){return e.key}})[0])",
		"apply":            "fetch.apply(null,{length:1,get 0(){return e.key}})",
		"headers":          "fetch('/',{headers:{a:Object.values({get k(){return e.key}})[0]}})",
		"bound object":     "function f(o,k){o.send(k)}let g=f.bind(null,{send:fetch});g(e.key)",
		"promise elements": "Promise.all([Promise.resolve(e.key)]).then(v=>fetch(v[0]))",
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte("document.onkeydown=e=>{"+body+"};"))
			requireWorkLimit(t, got)
		})
	}
}

func TestPrototypeCleared(t *testing.T) {
	mustNotDetect(t, "document.onkeydown=e=>{let o={__proto__:{k:e.key}};o.__proto__=null;fetch(o.k)};")
}

func TestDepthCapturedProperties(t *testing.T) {
	for name, src := range map[string]string{
		"closure":  "var env={x:{s:fetch}};function deliver(h){document.onkeydown=e=>h(e.key)}f0(k=>env.x.s(k));",
		"function": "function cb(){}cb.x={s:fetch};function deliver(h){document.onkeydown=e=>h.x.s(e.key)}f0(cb);",
	} {
		t.Run(name, func(t *testing.T) {
			firstResult(t, forwardCalls(maxCallNesting)+src)
			requireWorkLimit(t, Analyze(t.Context(), []byte(forwardCalls(maxKeyNesting)+src)))
		})
	}
}
