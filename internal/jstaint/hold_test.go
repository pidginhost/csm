package jstaint

import (
	"strings"
	"testing"
)

// make and box return an object of the same place in the code at every call, so
// a call renames what the calls before it returned.
const heldHelpers = `;function make(){return {};}function box(v){return {k:v};}function list(v){return [v];}` +
	`function first(a,b){navigator.sendBeacon("/c",a.k);}` +
	`function middle(a,b,c){navigator.sendBeacon("/c",b.k);}` +
	`function byDefault(a,b=make()){navigator.sendBeacon("/c",a.k);}` +
	`function afterPattern({p,q=make()},b){navigator.sendBeacon("/c",b.k);}` +
	`function Sender(a,b){navigator.sendBeacon("/c",a.k);}` +
	`class Field{f=make();constructor(a){navigator.sendBeacon("/c",a.k);}}` +
	`class Maker{f=make();constructor(a){this.a=a;this.b=make();}go(){navigator.sendBeacon("/c",this.a.k);}}` +
	`class Child extends Field{g=make();}`

func TestHeld_ValuesKeepTheirObjectsDuringACall(t *testing.T) {
	cases := map[string]string{}
	for name, body := range map[string]string{
		"array":              `fetch("/c",{body:JSON.stringify([box(e.key),box("x")])});`,
		"array element":      `fetch("/c?"+[box(e.key),box("x")][0].k);`,
		"array spread":       `fetch("/c?"+[...[box(e.key)],box("x")][0].k);`,
		"spread after":       `fetch("/c?"+[box(e.key),...[box("x")]][0].k);`,
		"object":             `fetch("/c",{body:JSON.stringify({a:box(e.key),b:box("x")})});`,
		"object spread":      `fetch("/c",{body:JSON.stringify({...{a:box(e.key)},b:box("x")})});`,
		"object spreads":     `fetch("/c?"+{a:box(e.key),...make(),b:box("x"),...{c:1},d:box("x")}.a.k);`,
		"spread then change": `var s={a:e.key};fetch("/c?"+{...s,b:(s.a="",make())}.a);`,
		"unknown name":       `fetch("/c",{body:JSON.stringify({[n]:box(e.key),b:box("x")})});`,
		"nested":             `fetch("/c",{body:JSON.stringify({a:{b:[box(e.key)]},c:{d:box("x")}})});`,
		"operand":            `fetch("/c?"+(list(e.key)+list("x")));`,
		"append":             `var s=list(e.key);s+=list("x");fetch("/c?"+s);`,
		"append to property": `var o={s:list(e.key)};o.s+=list("x");fetch("/c?"+o.s);`,
		"receiver":           `fetch("/c?"+list(e.key).concat(list("x")));`,
		"address":            `fetch(list("/c?"+e.key),{headers:make(),x:list("x")});`,
		"beacon address":     `navigator.sendBeacon(list("/c?"+e.key),list("x"));`,
		"argument":           `var o=make();o.k=e.key;first(o,make());`,
		"argument directly":  `first((q=make(),q.k=e.key,q),make());`,
		"filled later":       `var o=make();first(o,o.k=e.key);`,
		"middle argument":    `var o=make();o.k=e.key;middle(make(),o,make());`,
		"maybe call":         `var o=make();o.k=e.key;first(o,c&&make());`,
		"optional call":      `var o=make();o.k=e.key;first?.(o,make());`,
		"call":               `var o=make();o.k=e.key;first.call(null,o,make());`,
		"apply":              `var o=make();o.k=e.key;first.apply(null,[o,make()]);`,
		"default":            `var o=make();o.k=e.key;byDefault(o);`,
		"later argument":     `var o=make();o.k=e.key;afterPattern({p:1},o);`,
		"constructor":        `var o=make();o.k=e.key;new Sender(o,make());`,
		"class field":        `var o=make();o.k=e.key;new Field(o);`,
		"parent class":       `var o=make();o.k=e.key;new Child(o);`,
		"class object":       `var o=make();o.k=e.key;new Maker(o).go();`,
		"pattern default":    `var {a=box("x"),b}=box2(e.key);function box2(v){return {b:v};}fetch("/c?"+b);`,
		"pattern own":        `var o=make();o.b=e.key;var {a=make(),b}=o;fetch("/c?"+b);`,
		"pattern name":       `var o=make();o.b=e.key;var {[make().n]:a,b}=o;fetch("/c?"+b);`,
		"pattern array":      `var o=list(e.key);o[1]=e.key;var [a=list("x"),b]=[,o];fetch("/c?"+b);`,
		"pattern rest":       `var o=make();o.b=e.key;var {a=make(),...r}=o;fetch("/c?"+r.b);`,
		"rest of a rest":     `function tail(a,...r){return r;}fetch("/c?"+tail(0,tail(0,e.key)));`,
		"array rest again":   `function tail(a){var [x,...r]=a;return r;}fetch("/c?"+tail(tail([1,2,e.key])));`,
		"pattern elements":   `function none(){return [];}var o=none();o[0]={};o[1]=e.key;var [{[none().z]:a},b]=o;fetch("/c?"+b);`,
		"property":           `var o=make();o.a=(make(),e.key);fetch("/c?"+o.a);`,
		"property if unset":  `var o=make();o.a||=(make(),e.key);fetch("/c?"+o.a);`,
		"property by name":   `var o=make();o[(make(),"a")]=e.key;fetch("/c?"+o.a);`,
		"read by name":       `var o=make();o.a=e.key;fetch("/c?"+o[(make(),"a")]);`,
		"method by name":     `var o=make();o.a=e.key;o.f=function(){fetch("/c?"+this.a);};o[(make(),"f")]();`,
		"own maker":          `function node(){navigator.sendBeacon("/c",this.k);return {next:node};}var o=node();o.k=e.key;o.next();`,
		"settled":            `var r;function later(){return new Promise(function(f){r=f;});}var p=later();r((later(),e.key));p.then(function(k){fetch("/c?"+k);});`,
		"loop target":        `var o=make(),t={};o.a=e.key;for(t[(make(),"x")] of [o]){}fetch("/c?"+t.x.a);`,
		"finally":            `function f(){try{var o=make();o.k=e.key;return o;}finally{make();}}fetch("/c?"+f().k);`,
		"loop over":          `var l=list("a");for(var x of l){fetch("/c?"+x);list("x");l.push(e.key);}`,
		"mapped":             `fetch("/c?"+[box(e.key)].map(function(x){make();box("x");return x.k;}));`,
		"start of reduce":    `fetch("/c?"+[1].reduce(function(p){box("x");return p;},box(e.key)).k);`,
		"filtered":           `fetch("/c?"+list(e.key).filter(function(){list("x");return true;}));`,
		"spliced again":      `function cut(a){return a.splice(0,1,e.key);}var a=cut([1]);cut(a);fetch("/c?"+a);`,
		"promise":            `new Promise(function(r){r(box(e.key));box("x");}).then(function(o){fetch("/c?"+o.k);});`,
		"recursion":          `function f(v,i){return i?[{k:v},f("x",0)]:{z:1};}fetch("/c",{body:JSON.stringify(f(e.key,1))});`,
	} {
		cases[name] = body + `}` + heldHelpers + `;function rest(){`
	}
	detectsKey(t, cases)
}

func TestHeld_ValuesAreNotMixedUp(t *testing.T) {
	cases := map[string]string{}
	for name, body := range map[string]string{
		"argument":         `var o=make();o.k=e.key;first(make(),o);`,
		"array element":    `fetch("/c?"+[box("x"),box(e.key)][0].k);`,
		"last element":     `fetch("/c?"+[box(e.key),box("x")][1].k);`,
		"property":         `fetch("/c?"+{a:box("x"),b:box(e.key)}.a.k);`,
		"overwritten":      `fetch("/c?"+{a:box(e.key),a:box("x")}.a.k);`,
		"spread over":      `fetch("/c",{body:JSON.stringify({a:box(e.key),...{a:box("x")}})});`,
		"spread is a copy": `var s={a:""};fetch("/c?"+{...s,b:(s.a=e.key,make())}.a);`,
	} {
		cases[name] = body + `}` + heldHelpers + `;function rest(){`
	}
	ignoresKey(t, cases)
}

// A literal can have thousands of elements that a helper makes. Each call renames
// what the earlier ones returned.
func TestHeld_ManyValuesKeepTheirObjects(t *testing.T) {
	const calls = 8000
	more := strings.Repeat(`,box("")`, calls)
	for name, list := range map[string]string{
		"first":  `box(e.key)` + more,
		"middle": `box("")` + more[:calls*4] + `,box(e.key)` + more[calls*4:],
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(t.Context(), []byte(`function box(v){return {v:v};}`+
				`document.onkeydown=function(e){fetch("/c",{body:JSON.stringify([`+list+`])});};`))
			if got.Status != StatusAnalyzed || got.TotalResults != 1 {
				t.Fatalf("got %v (%s) with %d flows, want one flow", got.Status, got.Reason, got.TotalResults)
			}
		})
	}
}
