package jstaint

import "testing"

const recencyHelpers = `;function box(v){return {k:v};}function outer(v){return {q:box(v)};}` +
	`function fixed(){return {q:box("x")};}function deeper(v){return {r:outer(v)};}function same(v){return v;}` +
	`function send(o){navigator.sendBeacon("/c",JSON.stringify(o));}` +
	`function maybe(v){if(z)return null;return box(v);}function either(v){if(z)return v;return box("x");}` +
	`function thrower(v){if(z)throw v;throw box("x");}function Holder(v){this.b=box(v);}`

func recencyCases(bodies map[string]string) map[string]string {
	cases := map[string]string{}
	for name, body := range bodies {
		cases[name] = body + `}` + recencyHelpers + `;function rest(){`
	}
	return cases
}

// A handler runs for every key. The objects it made last time, which no variable
// holds any more, are not the ones it makes now.
func TestRecency_ObjectOfAnEarlierEventIsGone(t *testing.T) {
	const keep = `window.f=function(){return [q,r];};`
	ignoresKey(t, recencyCases(map[string]string{
		"made before the key": `var q=box("x"),r=box(e.key);` + keep + `send(q);`,
		"made after the key":  `var r=box(e.key),q=box("x");` + keep + `send(q);`,
		"linked to itself":    `var q=box("x"),r=box(e.key);` + keep + `send(q);r.r=q;`,
	}))
	detectsKey(t, recencyCases(map[string]string{
		"sent itself":    `var q=box("x"),r=box(e.key);` + keep + `send(r);`,
		"kept in a list": `last.push(box(e.key));var q=box("x"),r=box("y");` + keep + `send(last);};var last=[];function none(){`,
		"kept by name":   `send(last);last=box(e.key);box("x");};var last;function none(){`,
		"kept in itself": `var o=box(e.key);o.o=o;last=o;box("x");};var last;setInterval(function(){box("y");navigator.sendBeacon("/c",last.o.o.k);},9);function none(){`,
	}))
}

// A variable that got its object on either of two paths still holds one object,
// and a write to that reaches it.
func TestRecency_WriteReachesTheObjectOfEitherPath(t *testing.T) {
	ignoresKey(t, recencyCases(map[string]string{
		"cleared":                `var o=box(e.key);if(z)o=box("x");o.k="";send(o);`,
		"cleared, other order":   `var o=box("x");if(z)o=box(e.key);o.k="";send(o);`,
		"cleared, either path":   `var o;if(z)o=box(e.key);else o=box("x");o.k="";send(o);`,
		"cleared, in a property": `var o={p:box(e.key)};if(z)o.p=box("x");o.p.k="";send(o);`,
		"deleted":                `var o=box(e.key);if(z)o=box("x");delete o.k;send(o);`,
		"first one dropped":      `var a=box(e.key),b;if(z){a=null;b=box("x");}send(b);`,
	}))
	detectsKey(t, recencyCases(map[string]string{
		"not cleared":         `var o=box(e.key);if(z)o=box("x");send(o);`,
		"other property":      `var o=box(e.key);if(z)o=box("x");o.j="";send(o);`,
		"second name":         `var a=box(e.key),o=a;if(z)o=box("x");o.k="";send(a);`,
		"second name, listed": `var o=box(e.key),l=[o];if(z)o=box("x");o.k="";send(l);`,
		"argument":            `function f(o){if(z)o=box("x");o.k="";}var a=box(e.key);f(a);send(a);`,
		"one of two":          `var a=box(e.key),b=box(e.key),o=z?a:b;o.k="";send(b);`,
		"loop":                `var l=[],o;for(var i=0;i<3;i++){o=box(e.key);l.push(o);}o.k="";send(l);`,
	}))
}

// A helper returns an object of the same place in the code at every call. When
// only one of two paths called it again, the object from before is another one.
func TestRecency_ObjectOfALaterCallIsAnotherOne(t *testing.T) {
	ignoresKey(t, recencyCases(map[string]string{
		"nested helper":          `var a=box(e.key);if(a.k==="Enter")fetch("/save",{method:"POST",body:JSON.stringify(outer("x"))});`,
		"nested helper, sent":    `var a=box(e.key);if(a.k==="Enter")send(outer("x"));`,
		"deeper helper":          `var a=box(e.key);if(a.k==="Enter")send(deeper("x"));`,
		"constructor":            `var a=box(e.key);send(new Holder("x"));`,
		"async helper":           `async function w(v){return box(v);}var a=box(e.key);w("x").then(function(o){send(o);});`,
		"one of two helpers":     `var a=box(e.key),f=z?outer:same;send(f("x"));`,
		"either of two helpers":  `var a=box(e.key),f=z?outer:deeper;send(f("x"));`,
		"helper that may return": `var a=box(e.key);send(maybe("x"));`,
		"if":                     `var a=box(e.key),b;if(z)b=box("x");send(b);`,
		"if and else":            `var a=box(e.key),b;if(z){b=box("x");}else{b=box("y");}send(b);`,
		"switch":                 `var a=box(e.key),b;switch(a.k){case "Enter":b=box("x");break;case "s":b=box("y");break;}send(b);`,
		"conditional":            `var a=box(e.key);send(z?box("x"):"");`,
		"and":                    `var a=box(e.key);send(z&&box("x"));`,
		"or":                     `var a=box(e.key);send(z||box("x"));`,
		"or assignment":          `var a=box(e.key),b={};b.c||=box("x");send(b);`,
		"optional call":          `var a=box(e.key),b={c:0};z?.f(b.c=box("x"));send(b);`,
		"default":                `var a=box(e.key);var {b=box("x")}={};send(b);`,
		"try":                    `var a=box(e.key),b;try{b=outer("x");}catch(x){}send(b);`,
		"caught":                 `var a=box(e.key);try{if(z)throw box("x");throw box("y");}catch(x){send(x);}`,
		"finally":                `function f(){try{if(z)return box("x");return box("y");}finally{a.k;}}var a=box(e.key);send(f());`,
		"callback":               `var a=box(e.key);[1,2].forEach(function(){send(box("x"));});`,
		"mapped":                 `var a=box(e.key);send([1,2].map(function(){return box("x");}));`,
	}))
}

func TestRecency_KeyIsFoundInTheObjectFromBefore(t *testing.T) {
	detectsKey(t, recencyCases(map[string]string{
		"nested helper":         `var a=box(e.key);outer("x");send(a);`,
		"argument returned":     `var a=box(e.key);send(either(a));`,
		"one of two helpers":    `var a=box(e.key),f=z?fixed:same;send(f(a));`,
		"other helper first":    `var a=box(e.key),f=z?same:fixed;send(f(a));`,
		"if":                    `var a=box(e.key);if(z)box("x");send(a);`,
		"else":                  `var a=box(e.key);if(z){}else{box("x");}send(a);`,
		"conditional":           `var a=box(e.key);send(z?a:box("x"));`,
		"conditional, first":    `var a=box(e.key);send(z?box("x"):a);`,
		"or":                    `var a=box(e.key);send(a||box("x"));`,
		"or, made there":        `send(box(e.key)||box("x"));`,
		"and":                   `send(box("x")&&box(e.key));`,
		"or assignment":         `var b={c:box(e.key)};b.c||=box("x");send(b);`,
		"or assignment, result": `var b={c:box(e.key)};send(b.c||=box("x"));`,
		"or, own object":        `var b=box(e.key);b.c||=box("x");send(b.k);`,
		"optional call":         `var a=box(e.key);z?.f(box("x"));send(a);`,
		"optional index":        `var a=box(e.key);z?.[box("x")];send(a);`,
		"default":               `var a=box(e.key);var {b=box("x")}={b:a};send(b);`,
		"try":                   `var a=box(e.key);try{outer("x");}catch(x){}send(a);`,
		"caught":                `var a=box(e.key);try{if(z)throw a;throw box("x");}catch(x){send(x);}`,
		"caught, other order":   `var a=box(e.key);try{if(z)throw box("x");throw a;}catch(x){send(x);}`,
		"caught from a helper":  `var a=box(e.key);try{thrower(a);}catch(x){send(x);}`,
		"executor throws":       `var a=box(e.key);new Promise(function(){if(z){box("x");return;}throw a;}).catch(function(x){send(x);});`,
		"executor may return":   `var a=box(e.key);new Promise(function(){if(z)throw a;box("x");}).catch(function(x){send(x);});`,
		"finally":               `function f(){try{if(z)return a;return box("x");}finally{a.k;}}var a=box(e.key);send(f());`,
		"finally, other order":  `function f(){try{if(z)return box("x");return a;}finally{a.k;}}var a=box(e.key);send(f());`,
		"loop":                  `var a=box(e.key);while(z)box("x");send(a);`,
		"loop, next round":      `var b;for(var i=0;i<3;i++){send(b);b=box(e.key);}`,
		"loop, round after":     `var b,c;for(var i=0;i<3;i++){send(c);c=b;b=box(e.key);}`,
		"loop, collected":       `var l=[];for(var i=0;i<3;i++)l.push(box(i?"x":e.key));send(l);`,
		"loop, first round":     `var a;for(var i=0;i<3;i++){var b=box(i?"x":e.key);a=a||b;}send(a);`,
		"loop, linked":          `var a=null;for(var i=0;i<3;i++)a={next:a,k:i?"x":e.key};send(a);`,
		"callback":              `var a=box(e.key);[1,2].forEach(function(){box("x");});send(a);`,
	}))
	detectsKey(t, map[string]string{
		"other callback": `last=box(e.key);};var last,set=box("x");setInterval(function(){box("y");send(last);},9)` + recencyHelpers +
			`;function rest(){`,
	})
}
