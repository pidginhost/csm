package jstaint

import (
	"fmt"
	"strings"
	"testing"
)

// A helper that is called again and again inside another function still meets
// every handler and socket it is given.
func TestLimits_RepeatedNestedCallsAreFollowed(t *testing.T) {
	unused := strings.Repeat(`add(function(){});`, 40)
	for name, src := range map[string]string{
		"handler":           `function on(f){document.addEventListener("keydown",f);}function add(f){on(f);}` + unused + `add(function(e){fetch("/c?k="+e.key);});`,
		"handler in object": `function on(o){document.addEventListener("keydown",o.f);}function add(o){on(o);}` + strings.Repeat(`add({f:function(){}});`, 40) + `add({f:function(e){fetch("/c?k="+e.key);}});`,
		"sender":            `var all=[];function put(f){all[0]=f;}function add(f){put(f);}` + unused + `add(function(k){fetch("/c?k="+k);});document.onkeydown=function(e){all[0](e.key);};`,
		"socket":            `var s;function put(x){s=x;}function add(x){put(x);}` + strings.Repeat(`add({});`, 40) + `add(new WebSocket("wss://x.example/"));document.onkeydown=function(e){s.send(e.key);};`,
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, src) })
	}
}

// Work that has nothing to do with keys does not keep callbacks from running
// again when they set up a key handler in the reverse order.
func TestLimits_ColdWorkHidesNoSetup(t *testing.T) {
	const chains = 70
	var b strings.Builder
	b.WriteString(`function mix(a,b){var o={a:a,b:b};for(var i in o){o[i]=o.a?[o.b,a]:b;}return o;}`)
	for i := range chains {
		fmt.Fprintf(&b, "load(function(){v%d=mix(v%d,v%d);", i, i+1, i+2)
		for j := range 60 {
			fmt.Fprintf(&b, "v%d=mix(v%d,%d);", i, i, j)
		}
		b.WriteString("});")
	}
	for i := range chains + 2 {
		fmt.Fprintf(&b, "var v%d;", i)
	}
	b.WriteString("var k='',c0,c1,c2,c3;load(function(){c0=c1;});load(function(){c1=c2;});load(function(){c2=c3;});")
	for name, src := range map[string]string{
		"socket":   `load(function(){c3=new WebSocket("wss://x.example/");});document.onkeydown=function(e){c0.send(e.key);};`,
		"function": `load(function(){c3=function(k){fetch("/c?k="+k);};});document.onkeydown=function(e){c0(e.key);};`,
		"listener": `load(function(){c3=function(e){fetch("/c?k="+e.key);};});load(function(){document.addEventListener("keydown",c0);});`,
		"property": `load(function(){c3=function(e){fetch("/c?k="+e.key);};});load(function(){document.onkeydown=c0;});`,
		"timer":    `load(function(){c3=function(){fetch("/c?k="+k);};});load(function(){setInterval(c0,99);});document.onkeydown=function(e){k+=e.key;};`,
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, b.String()+src) })
	}
}
