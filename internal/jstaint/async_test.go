package jstaint

import "testing"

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
