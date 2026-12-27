package jstaint

import (
	"fmt"
	"strings"
	"testing"
)

const emitter = `class E{constructor(){this.h={};}on(t,f){(this.h[t]=this.h[t]||[]).push(f);}` +
	`emit(t,d){(this.h[t]||[]).forEach(f=>f(d));}}const p=new E();`

const handlerMap = `function h(e){H[e.type](e);}document.addEventListener("click",h);document.addEventListener("keydown",h);`

// A name that is known tells which function gets the key.
func TestNames_KeyReachesTheNamedFunction(t *testing.T) {
	for name, src := range map[string]string{
		"emitter":              emitter + `document.addEventListener("keydown",e=>p.emit("keydown",e));p.on("error",e=>hide());p.on("keydown",e=>fetch("/c?k="+e.key));`,
		"emitter and type":     emitter + `document.addEventListener("keydown",e=>p.emit(e.type,e));p.on("error",e=>hide());p.on("keydown",e=>fetch("/c?k="+e.key));`,
		"emitter, joined name": emitter + `document.addEventListener("keydown",e=>p.emit("key"+"down",e));p.on("keydown",e=>fetch("/c?k="+e.key));`,
		"emitter, any name":    emitter + `document.addEventListener("keydown",e=>p.emit(n,e));p.on("keydown",e=>fetch("/c?k="+e.key));`,
		"handler map":          `var H={click:function(e){hide();},keydown:function(e){fetch("/c?k="+e.key);}};` + handlerMap,
		"handler for click":    `var H={click:function(e){` + keyHook + `},keydown:function(e){hide();}};` + handlerMap,
		"handler, any key":     `var H={any:function(e){fetch("/c?k="+e.key);}};document.onkeydown=function(e){(H[e.type]||H.any)(e);};`,
		"map of functions":     `var H={a:function(){},b:function(k){fetch("/c?k="+k);}};var i="b";document.onkeydown=function(e){H[i](e.key);};`,
		"name changes":         `var H={a:function(){},b:function(k){fetch("/c?k="+k);}};var i="a";document.onclick=function(){i="b";};document.onkeydown=function(e){H[i](e.key);};`,
		"many names":           `var H={};function put(n){H[n]=function(e){fetch("/c?k="+e.key);};}function add(n){put(n);}` + `add("a");add("b");add("c");add("d");add("keydown");document.onkeydown=function(e){H.keydown(e);};`,
		"queue":                `var q=[];q.push({t:"view",d:"/p"});document.onkeydown=function(e){q.push({t:"key",d:e.key});};setInterval(function(){q.forEach(function(i){if(i.t=="key")fetch("/v?"+i.d);});},9);`,
		"queue, not the other": `var q=[];q.push({t:"view",d:"/p"});document.onkeydown=function(e){q.push({t:"key",d:e.key});};setInterval(function(){q.forEach(function(i){if(i.t!="view")fetch("/v?"+i.d);});},9);`,
		"queue, relabelled":    `var q=[];document.onkeydown=function(e){var o={t:"key",d:e.key};o.t="view";q.push(o);};setInterval(function(){q.forEach(function(i){if(i.t=="view")fetch("/v?"+i.d);});},9);`,
		"queue, changed later": `var q=[];document.onkeydown=function(e){q.push({t:"key",d:e.key});};setInterval(function(){q.forEach(function(i){i.t="view";});},9);setInterval(function(){q.forEach(function(i){if(i.t=="view")fetch("/v?"+i.d);});},9);`,
		"queue, either":        `var q=[];document.onkeydown=function(e){q.push({t:"key",d:e.key});};setInterval(function(){q.forEach(function(i){if(i.t=="view"||i.d)fetch("/v?"+i.d);});},9);`,
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, src) })
	}
}

// The file is not clean either: code can change a name unseen.
func TestNames_OtherFunctionsGetNoKey(t *testing.T) {
	for name, src := range map[string]string{
		"emitter": `class E{constructor(){this.h={};}on(t,f){(this.h[t]=this.h[t]||[]).push(f);}emit(t,d){(this.h[t]||[]).forEach(f=>f(d));}}` +
			`class Player extends E{constructor(){super();document.addEventListener("keydown",e=>this.emit("keydown",e));}}` +
			`const p=new Player();p.on("error",e=>fetch("/log?code="+e.code));p.on("keydown",e=>{if(e.key===" ")toggle();});`,
		"emitter with loop": `class E{constructor(){this.h={};}on(t,f){(this.h[t]=this.h[t]||[]).push(f);}emit(t,d){for(const f of this.h[t]||[])f(d);}}` +
			`const p=new E();document.addEventListener("keydown",e=>p.emit("keydown",e));p.on("error",e=>fetch("/log?code="+e.code));p.on("keydown",e=>{if(e.key===" ")toggle();});`,
		"handler map":       `var H={click:function(e){navigator.sendBeacon("/t","b="+e.which);},keydown:function(e){if(e.key=="Escape")hide();}};` + handlerMap,
		"queue":             `var q=[];document.addEventListener("keydown",e=>{q.push({t:"key",d:e.key});});q.push({t:"view",d:"/p"});setInterval(function(){q.forEach(function(i){if(i.t=="view")fetch("/v?"+i.d);});},9);`,
		"queue with loop":   `var q=[];document.addEventListener("keydown",e=>{q.push({t:"key",d:e.key});});q.push({t:"view",d:"/p"});setInterval(function(){for(var j=0;j<q.length;j++){var i=q[j];if(i.t==="view")fetch("/v?"+i.d);}},9);`,
		"queue, early exit": `var q=[];document.addEventListener("keydown",e=>{q.push({t:"key",d:e.key});});setInterval(function(){q.forEach(function(i){if(i.t!=="view")return;fetch("/v?"+i.d);});},9);`,
		"queue, and":        `var q=[];document.addEventListener("keydown",e=>{q.push({t:"key",d:e.key});});setInterval(function(){q.forEach(i=>i.t=="view"&&fetch("/v?"+i.d));},9);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(t.Context(), []byte(src)); got.Status != StatusUnclear || len(got.Results) != 0 {
				t.Fatalf("got %+v, want an unclear result", got)
			}
		})
	}
}

// Nor is it a keylogger when the other callbacks of the script need more work
// than the limit allows.
func TestNames_OtherFunctionsGetNoKeyInLargeScripts(t *testing.T) {
	var b strings.Builder
	b.WriteString("var o={};" + emitter)
	for i := range 40 {
		fmt.Fprintf(&b, "setTimeout(function(){o.h%d=o.h%d;},1);", i, i+1)
	}
	b.WriteString(strings.Repeat("setTimeout(function(){var t=o;"+strings.Repeat("t.p=t.h0;", 200)+"},1);", 320))
	b.WriteString("setTimeout(function(){o.h40=function(){};},1);")
	const listen = `document.addEventListener("keydown",e=>p.emit("keydown",e));p.on("error",e=>fetch("/log?code="+e.code));`
	got := Analyze(t.Context(), []byte(b.String()+listen+`p.on("keydown",e=>{if(e.key===" ")toggle();});`))
	if len(got.Results) != 0 || got.Status != StatusResourceLimit {
		t.Errorf("status %v with %d results, want a coverage gap", got.Status, len(got.Results))
	}
	firstResult(t, b.String()+listen+`p.on("keydown",e=>fetch("/c?k="+e.key));`)
}

// A shortcut map picks the function by the key. What that function sends tells
// little more than which one it is, so that is no leak.
func TestNames_FunctionPickedByTheKeyIsAGap(t *testing.T) {
	const src = `var M={a:function(e){hide();},s:function(e){fetch("/save?b="+e.which);}};document.onkeydown=function(e){PICK};`
	for name, pick := range map[string]string{
		"called":   `M[e.key](e);`,
		"variable": `var f=M[e.key];f&&f(e);`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(strings.ReplaceAll(src, "PICK", pick)))
			if got.Status != StatusUnclear || len(got.Results) != 0 {
				t.Fatalf("got %+v, want an unclear result", got)
			}
		})
	}
	firstResult(t, strings.ReplaceAll(src, "PICK", `(M[e.key]||M.s)(e);`))
}

// A name that changes where the analyzer does not see it never hides a leak.
func TestNames_UnseenChangeIsNotClean(t *testing.T) {
	const queue = `var q=[];document.onkeydown=function(e){var o={t:"key",d:e.key};CHANGE;q.push(o);};` +
		`setInterval(function(){q.forEach(function(i){if(i.t=="view")fetch("/v?"+i.d);});},9);`
	for name, change := range map[string]string{
		"define":      `Object.defineProperty(o,"t",{value:"view"})`,
		"reflect":     `Reflect.set(o,"t","view")`,
		"destructure": `[o.t]=["view"]`,
		"with":        `with(o){t="view";}`,
		"eval":        `eval("o.t='view'")`,
		"map":         `new Map([[1,o]]).get(1).t="view"`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(strings.ReplaceAll(queue, "CHANGE", change)))
			if got.Status == StatusAnalyzed && len(got.Results) == 0 {
				t.Fatal("a leak was reported as clean")
			}
		})
	}
	const pick = `var H={a:function(){},b:function(k){fetch("/c?k="+k);}};var i="a";CHANGE;document.onkeydown=function(e){H[i](e.key);};`
	for name, change := range map[string]string{
		"variable":  `[i]=["b"]`,
		"eval":      `eval("i='b'")`,
		"functions": `Object.defineProperty(H,"a",{value:H.b})`,
	} {
		t.Run("picked/"+name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(strings.ReplaceAll(pick, "CHANGE", change)))
			if got.Status == StatusAnalyzed && len(got.Results) == 0 {
				t.Fatal("a leak was reported as clean")
			}
		})
	}
}

// A method picked by a name can come from a class or another prototype.
func TestNames_InheritedMethods(t *testing.T) {
	const send = `(e){fetch("/c?k="+e.key);}`
	const call = `document.onkeydown=function(e){p.handleEvent(e);};`
	for name, src := range map[string]string{
		"class":          `class X{keydown` + send + `handleEvent(e){this[e.type](e);}}var p=new X();` + call,
		"class, joined":  `class X{onkeydown` + send + `handleEvent(e){this["on"+e.type](e);}}var p=new X();` + call,
		"parent class":   `class A{keydown` + send + `}class X extends A{handleEvent(e){this[e.type](e);}}var p=new X();` + call,
		"prototype":      `function P(){}P.prototype.keydown=function` + send + `;var p=new P();document.onkeydown=function(e){p[e.type](e);};`,
		"other name":     `class X{send(k){fetch("/c?k="+k);}}var p=new X(),n=["send"];document.onkeydown=function(e){p[n[0]](e.key);};`,
		"stored by name": `function P(){}["keydown"].forEach(function(n){P.prototype[n]=function` + send + `;});var p=new P();document.onkeydown=function(e){p.keydown(e);};`,
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, src) })
	}
	for name, src := range map[string]string{
		"by event": `class X{click(e){fetch("/c?b="+e.which);}keydown(e){hide();}handleEvent(e){this[e.type](e);}}var p=new X();` +
			`document.addEventListener("click",e=>p.handleEvent(e));` + call,
		"by key": `class X{s(e){fetch("/save?b="+e.which);}handleEvent(e){this[e.key](e);}}var p=new X();` + call,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(t.Context(), []byte(src)); got.Status != StatusUnclear {
				t.Fatalf("got %+v, want an unclear result", got)
			}
		})
	}
}
