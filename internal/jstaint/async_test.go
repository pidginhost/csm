package jstaint

import (
	"strings"
	"testing"
)

// An async function or a then() goes on in a state of its own. What it makes there
// is found by whoever gets its result.
func TestAsync_ResultKeepsTheObjectsMadeLater(t *testing.T) {
	const thrower = `async function w(v){if(z)throw box(v);box("y");box("w");return "";}`
	const returner = `async function w(v){if(z)return box(v);await 0;box("y");box("w");return "";}`
	const after = `async function w(v){await 0;return box(v);}`
	detectsKey(t, recencyCases(map[string]string{
		"thrown before other calls":   thrower + `w(e.key).catch(function(x){send(x);});`,
		"thrown after other calls":    `async function w(v){if(z){box("y");box("w");return "";}throw box(v);}w(e.key).catch(function(x){send(x);});`,
		"thrown and awaited":          thrower + `(async function(){try{await w(e.key);}catch(x){send(x);}})();`,
		"thrown by one of two":        thrower + `async function u(v){box("y");box("w");}var f=z?w:u;f(e.key).catch(function(x){send(x);});`,
		"thrown by the other of two":  `async function u(v){box("y");box("w");}` + thrower + `var f=z?u:w;f(e.key).catch(function(x){send(x);});`,
		"returned before other calls": returner + `w(e.key).then(function(x){send(x);});`,
		"returned after an await":     `async function w(v){await 0;if(z)return box(v);box("y");box("w");return "";}w(e.key).then(function(x){send(x);});`,
		"returned and awaited":        returner + `(async function(){send(await w(e.key));})();`,
		"made after an await":         after + `w(e.key).then(o=>send(o));`,
		"literal after an await":      `var w=async v=>{await 0;return {k:v};};w(e.key).then(o=>send(o));`,
		"nested after an await":       `async function w(v){await 0;return outer(v);}w(e.key).then(o=>send(o.q.k));`,
		"thrown after an await":       `async function w(v){await 0;throw box(v);}w(e.key).catch(o=>send(o));`,
		"filled after an await":       `async function w(v){var o={};await 0;o.k=v;return o;}w(e.key).then(o=>send(o));`,
		"other object cleared":        `var q,p=(async v=>{q=box("x");await 0;return box(v);})(e.key);q.k="";p.then(o=>send(o));`,
		"two calls":                   after + `w(e.key).then(o=>send(o));w("x");`,
		"two calls, kept":             after + `var p=w(e.key);w("x");p.then(o=>send(o));`,
		"through another function":    after + `async function u(v){return w(v);}u(e.key).then(o=>send(o));`,
		"awaited by another function": after + `async function u(v){return (await w(v)).k;}u(e.key).then(o=>send(o));`,
		"then":                        `Promise.resolve(e.key).then(v=>({k:v})).then(o=>send(o.k));`,
		"then, helper":                `var a=box("x");Promise.resolve(e.key).then(v=>box(v)).then(o=>send(o.k));`,
		"then, three times":           `Promise.resolve(e.key).then(v=>({k:v})).then(o=>({j:o})).then(o=>send(o.j.k));`,
		"then, awaited":               `(async function(){var o=await Promise.resolve(e.key).then(v=>({k:v}));send(o.k);})();`,
		"then, async function":        `Promise.resolve(e.key).then(async v=>{await 0;return box(v);}).then(o=>send(o));`,
		"then, async function throws": `Promise.resolve(e.key).then(async v=>{await 0;throw box(v);}).catch(o=>send(o));`,
		"then, first of two":          `Promise.resolve(e.key).then(v=>box(v),v=>{box("y");box("w");}).then(o=>send(o));`,
		"then, second of two":         `Promise.reject(e.key).then(v=>{box("y");box("w");},v=>box(v)).then(o=>send(o));`,
		"then, in a loop":             `var p;for(var i=0;i<3;i++)p=Promise.resolve(e.key).then(v=>box(v));p.then(o=>send(o));`,
		"then, one path":              `Promise.resolve(e.key).then(v=>{if(z)return box(v);box("y");box("w");return "";}).then(o=>send(o));`,
		"thrown in then":              `Promise.resolve(e.key).then(v=>{if(z)throw box(v);box("y");box("w");}).catch(o=>send(o));`,
		"kept by catch":               `Promise.resolve(box(e.key)).catch(v=>{box("y");box("w");}).then(o=>send(o));`,
		"catch":                       `Promise.reject(e.key).catch(v=>({k:v})).then(o=>send(o.k));`,
		"passed on by then":           `Promise.resolve(box(e.key)).then(null,v=>{box("y");}).then(o=>send(o));`,
		"finally":                     `Promise.resolve(box(e.key)).finally(()=>{box("y");box("w");}).then(o=>send(o));`,
		"finally throws":              `Promise.resolve("x").finally(async()=>{await 0;throw box(e.key);}).catch(o=>send(o));`,
		"finally returns a rejection": `Promise.resolve("x").finally(()=>Promise.reject(box(e.key))).catch(o=>send(o));`,
		"changed by finally":          `var a=box("x");Promise.resolve(a).finally(()=>{a.k=e.key;}).then(o=>send(o));`,
		"array of async functions":    `[e.key].map(async v=>{await 0;return box(v);})[0].then(o=>send(o));`,
		"changed by then":             `var a=box("x");Promise.resolve(a).then(o=>{o.k=e.key;return o;}).then(o=>send(o));`,
	}))
}

func TestAsync_ResultIsNotMixedUpWithOtherObjects(t *testing.T) {
	const after = `async function w(v){await 0;return box(v);}`
	ignoresKey(t, recencyCases(map[string]string{
		"thrown":                 `async function w(v){if(z)throw box("n");box("y");box("w");return "";}var a=box(e.key);w("q").catch(function(x){send(x);});`,
		"returned":               `async function w(v){if(z)return box("n");await 0;box("y");return "";}var a=box(e.key);w("q").then(function(x){send(x);});`,
		"made after an await":    after + `var a=box(e.key);w("x").then(function(o){send(o);});`,
		"made before an await":   `var q={};(async(v,q)=>{q.o=box("x");await 0;return box(v);})(e.key,q);send(q);`,
		"awaited":                after + `var a=box(e.key);(async function(){send(await w("x"));})();`,
		"literal":                `async function w(v){await 0;return {k:v};}w(e.key);w("x").then(function(o){send(o);});`,
		"thrown after an await":  `async function w(v){await 0;throw box(v);}var a=box(e.key);w("x").catch(function(o){send(o);});`,
		"thrown is not returned": after + `async function u(v){await 0;throw box(v);}u(e.key).then(function(o){send(o);});`,
		"then":                   `var a=box(e.key);Promise.resolve("x").then(v=>box(v)).then(o=>send(o));`,
		"then, other property":   `Promise.resolve(e.key).then(v=>({k:v,j:1})).then(o=>send(o.j));`,
		"thrown in then":         `var a=box(e.key);Promise.resolve("x").then(v=>{throw box(v);}).catch(o=>send(o));`,
		"then, first of two":     `var a=box(e.key);Promise.resolve("x").then(v=>box(v),v=>{box("y");box("w");}).then(o=>send(o));`,
		"returned by finally":    `Promise.resolve("x").finally(()=>box(e.key)).then(o=>send(o));`,
		"runs later":             `var a=box("x");Promise.resolve(e.key).then(v=>{a.k=v;return 1;});send(a);`,
	}))
}

// What the function makes until its first await and what it makes in the end are
// followed apart. An object that the caller has by then may or may not be the one
// in the result, so a write to the first says nothing about the second.
func TestAsync_WriteToAnotherObjectLeavesTheResultAlone(t *testing.T) {
	const onePath = `var q,p=(async v=>{if(z){q=box("x");await 0;return box(v);}box("a");box("b");q=box("x");await 0;return "";})(e.key);`
	const noAwait = `var q,p=(async v=>{if(z){q=box("x");await 0;return box(v);}box("a");q=box("x");return "";})(e.key);`
	const thrown = `var q,p=(async v=>{if(z){q=box("x");await 0;throw box(v);}box("a");box("b");q=box("x");await 0;return "";})(e.key);`
	detectsKey(t, recencyCases(map[string]string{
		"cleared":                   onePath + `q.k="";p.then(o=>send(o));`,
		"deleted":                   onePath + `delete q.k;p.then(o=>send(o));`,
		"cleared, other path ends":  noAwait + `q.k="";p.then(o=>send(o));`,
		"cleared, thrown":           thrown + `q.k="";p.catch(o=>send(o));`,
		"cleared, awaited":          `(async()=>{` + noAwait + `q.k="";send(await p);})();`,
		"cleared, inner object":     strings.ReplaceAll(noAwait, `return box(v)`, `return outer(v)`) + `q.k="";p.then(o=>send(o.q));`,
		"same object, written":      `var q,p=(async()=>{q=box("x");var r=q;await 0;box("y");return r;})();q.k=e.key;p.then(o=>send(o));`,
		"cleared before the change": `var q=box("x"),p=(async v=>{await 0;q.k=v;return q;})(e.key);q.k="";p.then(o=>send(o));`,
		"inner one changed":         `var q={o:{}},p=(async v=>{await 0;q.o.k=v;return q;})(e.key);p.then(o=>send(o));`,
	}))
	ignoresKey(t, recencyCases(map[string]string{
		"cleared in the result":    `(async v=>{await 0;return box(v);})(e.key).then(o=>{delete o.k;send(o);});`,
		"sent before the change":   `var q=box("x");(async v=>{await 0;q.k=v;return q;})(e.key);send(q);`,
		"other object of a helper": `var a=box(e.key);(async()=>{if(z){box("x");await 0;return box("n");}box("a");return "";})().then(o=>send(o));`,
	}))
}

// A finally() callback has no part in what the promise passes on.
func TestAsync_FinallyKeepsItsObjectsApart(t *testing.T) {
	const kept = `finally(function(){a=box(e.key);})`
	ignoresKey(t, recencyCases(map[string]string{
		"key stored":             `var a=box("i");Promise.resolve(box("p")).` + kept + `.then(o=>send(o));`,
		"key stored, variable":   `var a=box("i"),p=box("p");Promise.resolve(p).` + kept + `;send(p);`,
		"key stored, awaited":    `(async function(){var a=box("i");send(await Promise.resolve(box("p")).` + kept + `);})();`,
		"key stored, one path":   `var a=box("i");Promise.resolve(box("p")).finally(function(){if(z)a=box(e.key);}).then(o=>send(o));`,
		"key replaced":           `var a=box(e.key);Promise.resolve(box("p")).finally(function(){a=box("n");}).then(o=>send(o));`,
		"key replaced, nested":   `var a=box(e.key);Promise.resolve(outer("p")).finally(function(){a=box("n");}).then(o=>send(o));`,
		"rejected, key stored":   `var a=box("i");Promise.reject(box("p")).` + kept + `.catch(o=>send(o));`,
		"key stored by an async": `var a=box("i");Promise.resolve(box("p")).finally(async()=>{await 0;a=box(e.key);}).then(o=>send(o));`,
	}))
	detectsKey(t, recencyCases(map[string]string{
		"key passed on":   `var a=box("i");Promise.resolve(box(e.key)).finally(function(){a=box("n");}).then(o=>send(o));`,
		"key object sent": `var a=box("i");Promise.resolve(box("p")).finally(function(){a=box(e.key);send(a);});`,
		"added, then new": `var a=box("i");Promise.resolve(a).finally(()=>{a.k=e.key;box("y");}).then(o=>send(o));`,
	}))
}

// A browser function given to finally ends with no code of the script to run,
// and the promise keeps its value.
func TestAsync_FinallyWithABrowserFunctionKeepsTheValue(t *testing.T) {
	for _, src := range []string{
		`document.onkeydown=e=>{Promise.resolve(e.key).finally(fetch.bind(null,"/p")).then(k=>fetch(k))};`,
		`document.onkeydown=e=>{Promise.resolve(e.key).finally(fetch).then(k=>fetch(k))};`,
		`document.onkeydown=e=>{Promise.reject(e.key).finally(fetch).catch(k=>fetch(k))};`,
		`document.onkeydown=e=>{Promise.resolve(e.key).finally(window.q?fetch:function(){}).then(k=>fetch(k))};`,
		`document.onkeydown=e=>{Promise.resolve(e.key).finally(window.q?fetch:()=>{throw 0}).then(k=>fetch(k))};`,
		`document.onkeydown=e=>{Promise.reject(e.key).finally(window.q?()=>{throw 0}:navigator.sendBeacon).catch(k=>fetch(k))};`,
	} {
		firstResult(t, src)
	}
	if got := Analyze(t.Context(), []byte(`document.onkeydown=e=>{Promise.resolve(e.key).finally(fetch)};`)); len(got.Results) != 0 {
		t.Errorf("finally passes no value, got %+v", got.Results)
	}
}

func TestAsync_TimerOnlyReceivesItsOwnPromiseArgument(t *testing.T) {
	const start = `document.onkeydown=e=>{window.k=e.key;}; Promise.`
	for _, call := range []string{
		`resolve("fetch(window.k)").finally(setTimeout)`,
		`reject("fetch(window.k)").finally(setInterval)`,
		`resolve("fetch(window.k)").catch(setTimeout)`,
		`reject("fetch(window.k)").then(setTimeout)`,
		`resolve("fetch(window.k)").then(null,setTimeout)`,
	} {
		mustNotDetect(t, start+call)
	}
	mustNotExamine(t, start+`resolve("fetch(window.k)").then(setTimeout)`)
	mustNotExamine(t, start+`reject("fetch(window.k)").catch(setTimeout)`)
}
