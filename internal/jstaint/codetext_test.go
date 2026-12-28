package jstaint

import (
	"strings"
	"testing"
	"time"
)

// mustNotExamine expects a visible coverage gap for code the analysis cannot read.
func mustNotExamine(t *testing.T, src string) {
	t.Helper()
	got := Analyze(t.Context(), []byte(src))
	if got.Status != StatusUnreadableCode || len(got.Results) != 0 || !strings.HasPrefix(got.Reason, got.Status.String()) {
		t.Fatalf("got %+v, want unreadable code", got)
	}
}

func TestCodeText_TimerRunsAString(t *testing.T) {
	startsHook(t, map[string]string{
		"handler in string":     `setTimeout("document.onkeydown=function(e){fetch('/c?k='+e.key);}",9);`,
		"single quotes":         `setTimeout('document.onkeydown=function(e){fetch("/c?k="+e.key);}',9);`,
		"template":              "setTimeout(`document.onkeydown=function(e){fetch('/c?k='+e.key);}`,9);",
		"interval":              `setInterval("document.onkeydown=function(e){fetch('/c?k='+e.key);}",9);`,
		"window":                `window.setTimeout("document.onkeydown=function(e){fetch('/c?k='+e.key);}",9);`,
		"window in brackets":    `window["setTimeout"]("document.onkeydown=function(e){fetch('/c?k='+e.key);}",9);`,
		"escaped quotes":        `setTimeout("document.onkeydown=function(e){fetch(\"/c?k=\"+e.key);}",9);`,
		"escaped letters":       `setTimeout("document.onkeydown=function(e){\x66\u0065\u{74}ch('/c?k='+e.key);}",9);/*fetch*/`,
		"joined":                `setTimeout("document.onkeydown=function(e){fe"+"tch('/c?k='+e.key);}",9);/*fetch*/`,
		"calls a function":      `function f(){document.onkeydown=function(e){fetch("/c?k="+e.key);};}setTimeout("f()",9);`,
		"string in string":      `setTimeout("setTimeout(\"document.onkeydown=function(e){fetch('/c?k='+e.key);}\",9)",9);`,
		"global set by handler": `var k="";document.onkeydown=function(e){k=e.key;};setInterval("fetch('/c?k='+k)",9);`,
		"global set by string":  `document.onkeydown=function(e){fetch("/c?k="+e.key+u);};setTimeout("var u='x';",9);`,
		"names shared":          `setTimeout("a1=[]",1);document.onkeydown=function(e){a1.push(e.key);};setInterval("fetch('/c?k='+a1.join())",9);`,
		"names of strings":      `document.onkeydown=function(e){window.b1=e.key;};setInterval("c1=b1",9);setInterval("fetch('/c?k='+c1)",9);`,
		"key as argument":       `function f(k){fetch("/c?k="+k);}document.onkeydown=function(e){setTimeout("f('"+e.key+"')",9);};`,
		"key in double quotes":  `function f(k){fetch("/c?k="+k);}document.onkeydown=function(e){setTimeout('f("'+e.key+'")',9);};`,
		"key in template":       "function f(k){fetch('/c?k='+k);}document.onkeydown=function(e){setTimeout(`f('${e.key}')`,9);};",
		"key code":              `document.onkeydown=function(e){setTimeout("fetch('/c?k='+"+e.keyCode+")",9);};`,
		"key in an address":     `document.onkeydown=function(e){setTimeout("fetch('/c?k="+e.key+"&t=1')",9);};`,
		"extra arguments":       `function f(k){fetch("/c?k="+k);}document.onkeydown=function(e){setTimeout("f('"+e.key+"')",9,1,2);};`,
		"no delay":              `function f(k){fetch("/c?k="+k);}document.onkeydown=function(e){setTimeout("f('"+e.key+"')");};`,
		"held in a variable":    `var s="document.onkeydown=function(e){fetch('/c?k='+e.key);}";setTimeout(s,9);`,
		"assigned later":        `var s;s="document.onkeydown=function(e){fetch('/c?k='+e.key);}";setTimeout(s,9);`,
		"held in a property":    `var o={s:"document.onkeydown=function(e){fetch('/c?k='+e.key);}"};setTimeout(o.s,9);`,
		"function or string":    `var s=function(){};if(c)s="document.onkeydown=function(e){fetch('/c?k='+e.key);}";setTimeout(s,9);`,
	})
	neverStartsHook(t, map[string]string{
		"plain call":          `setTimeout("tick()",9);document.onkeydown=function(e){x=e.key;};fetch("/a");`,
		"key not sent":        `document.onkeydown=function(e){setTimeout("show('"+e.key+"')",9);};fetch("/a");`,
		"own timer":           `function setTimeout(s){}setTimeout("document.onkeydown=function(e){fetch('/c?k='+e.key);}",9);`,
		"other object":        `q.setTimeout("document.onkeydown=function(e){fetch('/c?k='+e.key);}",9);`,
		"local name":          `document.onkeydown=function(e){var k=e.key;setTimeout("fetch('/c?k='+k)",9);};`,
		"function variable":   `var f=function(){};document.onkeydown=function(e){x=e.key;setTimeout(f,9);};fetch("/a");`,
		"unknown callback":    `function later(f){setTimeout(f,9);}later(done);document.onkeydown=function(e){x=e.key;};fetch("/a");`,
		"text elsewhere":      `var o={run:"a b"};function T(){this.run=function(){};setTimeout(this.run,9);}new T();document.onkeydown=function(e){x=e.key;};fetch("/a");`,
		"timer name reused":   `var t=setTimeout;t(function(){},9);document.onkeydown=function(e){x=e.key;};fetch("/a?b=(c)");`,
		"timer handed on":     `function f(t,m){t(function(){show(m);},9);}f(setTimeout,"a (b)=c");document.onkeydown=function(e){x=e.key;};fetch("/a");`,
		"joined text":         `document.onkeydown=function(e){x=e.key;};function hide(id){setTimeout("hide('"+id.replace("#","")+"','"+String(id)+"')",9);}hide("#a");fetch("/a");`,
		"joined plain value":  `document.onkeydown=function(e){x=e.key;};for(var i=0;i<3;i++)setTimeout("tick("+i+",'"+n+"')",9);fetch("/a");`,
		"timer is not called": `function f(){setTimeout("a b",9);}document.onkeydown=function(e){x=e.key;};fetch("/a");`,
	})
}

func TestCodeText_UnreadableCodeIsAGap(t *testing.T) {
	const tail = `document.onkeydown=function(e){x=e.key;};fetch("/a");`
	for name, src := range map[string]string{
		"not a script":       `setTimeout("a b",9);`,
		"unknown name":       `setTimeout("go"+n+"()",9);`,
		"unknown code":       `function f(c){setTimeout(c,9);}f("run()");`,
		"built in variable":  `var s="run("+n+")";setTimeout(s,9);`,
		"text of a key":      `document.onkeydown=function(e){setTimeout(String.fromCharCode(e.which),9);};`,
		"decoded":            `setTimeout(atob("Z28oKQ=="),9);`,
		"decoded variable":   `var s=atob("Z28oKQ==");setTimeout(s,9);`,
		"joined pieces":      `setTimeout(["g","o()"].join(""),9);`,
		"added to a string":  `var s="x=1;";s+="go()";setTimeout(s,9);`,
		"string or other":    `var s="x=1;";if(c)s=atob("Z28oKQ==");setTimeout(s,9);`,
		"property of other":  `var o={s:"x=1;"};o.s=unescape(o.t);setTimeout(o.s,9);`,
		"long name":          `setTimeout(c?"x=1;":"go()",9);`,
		"grouped":            `var s;s=[("go()")];setTimeout(s[0],9);`,
		"other name":         `var t=setTimeout;t("go()",9);`,
		"other window name":  `var t=window.setInterval;t("go()",9);`,
		"name of a property": `var o={t:setTimeout};o.t("go()",9);`,
		"name taken out":     `var {setTimeout:t}=window;t("go()",9);`,
		"comma":              `(0,setTimeout)("go()",9);`,
		"call":               `setTimeout.call(window,"go()",9);`,
		"apply":              `setTimeout.apply(window,["go()",9]);`,
		"bind":               `setTimeout.bind(null,"go()",9)();`,
		"bind later":         `setTimeout.bind(null)("go()",9);`,
		"spread":             `setTimeout(...["go()",9]);`,
		"called by built-in": `["go()"].forEach(setTimeout);`,
		"joined code":        `var c="go()";setTimeout("x=1;"+c,9);`,
		"joined, built code": `var c="go%)".replace("%","(");setTimeout("x=1;"+c,9);`,
		"joined, from parts": `var c=["go","(",")"].join("");setTimeout("x=1;"+c,9);`,
		"joined, decoded":    `setTimeout("x=1;"+atob("Z28oKQ=="),9);`,
		"cut out":            `function f(c){setTimeout(c.slice(1),9);}f(n);`,
		"only joined code":   `var c="go()";setTimeout(""+c,9);`,
		"leaves the string":  `var c="');go('";setTimeout("f('"+c+"')",9);`,
		"stored text":        `localStorage.setItem("c","go()");setTimeout(localStorage.getItem("c"),9);`,
		"loaded text":        `var r=new XMLHttpRequest();setTimeout(r.responseText,9);`,
		"quote in a comment": `document.onkeydown=function(e){setTimeout("/*'*/f('/c?k='+"+e.keyCode+");/*'*/",9);};`,
		"name of a value":    `document.onkeydown=function(e){setTimeout("csm$value0;/*'*/f("+e.keyCode+");/*'*/",9);};`,
		"value in a comment": `document.onkeydown=function(e){setTimeout("f();//"+e.key,9);};`,
		"no brackets":        "function f(c){setTimeout(c,9);}f('go`1`');",
		"arguments in array": `setTimeout("run("+n+")",9,...l);`,
	} {
		t.Run(name, func(t *testing.T) { mustNotExamine(t, src+tail) })
	}
	t.Run("finding wins", func(t *testing.T) {
		firstResult(t, `setTimeout("a b",9);`+keyHook)
	})
}

// Text stays unread code however a script takes it apart or converts it.
func TestCodeText_ConvertedTextIsAGap(t *testing.T) {
	for name, text := range map[string]string{
		"valueOf":          `P.valueOf()`,
		"repeat":           `P.repeat(1)`,
		"normalize":        `P.normalize()`,
		"padEnd":           `P.padEnd(1)`,
		"padStart":         `"".padStart(9,P)`,
		"trimStart":        `P.trimStart()`,
		"lower case":       `P.toLowerCase()`,
		"text object":      `new String(P)`,
		"array":            `[P]`,
		"new array":        `new Array(P)`,
		"flat array":       `[P].flat()[0]`,
		"split":            `("x|"+P).split("|")[1]`,
		"split and pop":    `("x|"+P).split("|").pop()`,
		"split and loop":   `(()=>{for(var x of P.split("|"))return x;})()`,
		"split and spread": `[...P.split("|")][0]`,
		"match":            `P.match(/.*/)[0]`,
		"match all":        `P.matchAll(/.*/g).next().value[0]`,
		"template":         "`${P}`",
		"parsed":           `JSON.parse(JSON.stringify(P))`,
		"parsed property":  `JSON.parse(JSON.stringify({a:P})).a`,
		"mapped":           `[1].map(function(){return P;})[0]`,
		"own conversion":   `{toString:function(){return P;}}`,
		"property":         `(o.p="x=1;",o.p+=P,o.p)`,
	} {
		t.Run(name, func(t *testing.T) {
			mustNotExamine(t, `var o={},P="go()";document.onkeydown=function(e){x=e.key;};fetch("/a");setTimeout(`+text+`,9);`)
		})
	}
	for name, src := range map[string]string{
		"raw template":     "setTimeout(String.raw`go()`,9);",
		"parsed literal":   `setTimeout(JSON.parse('"go()"'),9);`,
		"function text":    `function h(){}setTimeout("("+h.toString()+")()",9);`,
		"function joined":  `function h(){}var s="("+h+")()";setTimeout(s,9);`,
		"escaped brackets": `function f(c){setTimeout(c,9);}f("go\x28\x29");`,
		"no brackets":      `function f(c){setTimeout(c,9);}f("new go");`,
		"promise":          `Promise.resolve("go()").then(setTimeout);`,
	} {
		t.Run(name, func(t *testing.T) {
			mustNotExamine(t, src+`document.onkeydown=function(e){x=e.key;};fetch("/a");`)
		})
	}
}

// Outside of quotes a joined string is part of the code, and inside of them one
// with a quote can be.
func TestCodeText_JoinedStringIsAGap(t *testing.T) {
	const store = `var k="";document.onkeydown=function(e){k=e.key;};`
	const hook = `function go(){document.onkeydown=function(e){fetch("/c?k="+e.key);};}`
	for name, src := range map[string]string{
		"name of a variable":  store + `var p="k";setInterval("fetch('/c?k='+"+p+")",9);`,
		"name from an object": store + `for(var p in {k:1})setInterval("fetch('/c?k='+"+p+")",9);`,
		"name from keys":      store + `Object.keys({k:1}).forEach(function(p){setInterval("fetch('/c?k='+"+p+")",9);});`,
		"name in an array":    store + `setInterval("fetch('/c?k='+"+["k"]+")",9);`,
		"name as argument":    store + `function r(p){setInterval("fetch('/c?k='+"+p+")",9);}r("k");`,
		"leaves the quotes":   store + `var x="'+k+'";setInterval("fetch('/c?k="+x+"')",9);`,
		"leaves a template":   store + "var x=\"${k}\";setInterval(\"fetch(`/c?k=\"+x+\"`)\",9);",
		"escaped quote":       store + `var x="\x27+k+\x27";setInterval("fetch('/c?k="+x+"')",9);`,
		"called":              hook + `var p="go";setTimeout(p+"()",9);`,
		"called with space":   hook + `var p="go";setTimeout(p+" ()",9);`,
		"called parameter":    hook + `function r(p){setTimeout(p+"()",9);}r(n);`,
		"called in template":  hook + "var p=\"go\";setTimeout(`${p}()`,9);",
		"called number text":  hook + `setTimeout((24).toString(36)+"()",9);`,
		"called property":     hook + `var p="go";setTimeout(p+".call()",9);`,
		"assigned":            hook + `var p="onload";setTimeout(p+"=go",9);`,
		"constructed":         hook + `var p="go";setTimeout("new "+p,9);`,
		"function name":       hook + `setTimeout("window["+go.name+"]()",9);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(t.Context(), []byte(src)); got.Status != StatusUnreadableCode && len(got.Results) == 0 {
				t.Fatalf("got %+v, want unreadable code", got)
			}
		})
	}
	for name, src := range map[string]string{
		"number":       `for(var i=0;i<3;i++)setTimeout("tick("+i+")",9);`,
		"parameter":    `function next(i){setTimeout("next("+(i+1)+")",9);}next(0);`,
		"quoted name":  `var id="panel";setTimeout("hide('"+id+"')",9);`,
		"quoted parts": `function hide(id){setTimeout("hide('"+id+"','fast')",9);}hide("a-b");`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(src+`document.onkeydown=function(e){x=e.key;};fetch("/a");`))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Fatalf("got %+v, want a clean result", got)
			}
		})
	}
}

func TestCodeText_OtherTextIsNoGap(t *testing.T) {
	for name, src := range map[string]string{
		"option":        `function T(o){this.o=o;}T.prototype.go=function(){setTimeout(this.o.done,9);};new T({html:"<a onclick='x()'>",done:cb}).go();`,
		"spread call":   `function later(...a){setTimeout(...a);}later(function(){x=1;},9);`,
		"text argument": `function say(t){setTimeout(function(){show(t.trim().split("(")[0]);},9);}say("a (b)");`,
		"measured":      `var s="a (b)";setTimeout(function(){},s.split(" ").length);`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(src+`document.onkeydown=function(e){x=e.key;};fetch("/a");`))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Fatalf("got %+v, want a clean result", got)
			}
		})
	}
}

func TestCodeText_NestingIsBounded(t *testing.T) {
	code := keyHook
	for range 12 {
		code = `setTimeout("` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(code) + `",9);`
		if len(code) > MaxSourceBytes {
			break
		}
	}
	if got := Analyze(t.Context(), []byte(code)); len(got.Results) == 0 && got.Status != StatusUnreadableCode {
		t.Fatalf("got %+v, want a finding or unreadable code", got)
	}
}

func TestCodeText_ExpansionIsBounded(t *testing.T) {
	limit := limitDeadline(20 * time.Second)
	const tail = `document.onkeydown=function(e){x=e.key;};fetch("/a");`
	for name, src := range map[string]string{
		"long text":            `setTimeout(` + strings.Repeat(`"a"+`, 900) + `"a",9);` + strings.Repeat(`setTimeout("a b",9);`, 80_000) + tail,
		"timers times strings": strings.Repeat(`s="";`, 150_000) + strings.Repeat(`setTimeout(s);`, 80_000) + tail,
		"text runs itself":     `o={s:"setTimeout(o.s);o={s:'setTimeout(o.s);setTimeout(o.s)'}"};` + strings.Repeat(`setTimeout(o.s);`, 1000) + tail,
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			got := Analyze(t.Context(), []byte(src))
			if got.Status == StatusAnalyzed || got.Status == StatusPanic {
				t.Fatalf("got %+v, want a coverage gap", got)
			}
			if took := time.Since(start); took > limit {
				t.Fatalf("took %v", took)
			}
		})
	}
}
