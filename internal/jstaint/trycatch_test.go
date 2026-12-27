package jstaint

import "testing"

func TestTryCatch_ValueReadInTryIsSentFromCatch(t *testing.T) {
	detectsKey(t, map[string]string{
		"overwritten variable":     `var k="";try{k=e.key;run();k="";}catch(x){fetch("/c?k="+k);}`,
		"overwritten in one go":    `var k="";try{k=e.key,run(),k="";}catch(x){fetch("/c?k="+k);}`,
		"read before":              `var k=e.key;try{run();k="";}catch(x){fetch("/c?k="+k);}`,
		"overwritten property":     `var o={};try{o.k=e.key;run();o.k="";}catch(x){fetch("/c?k="+o.k);}`,
		"deleted property":         `var o={};try{o.k=e.key;run();delete o.k;}catch(x){fetch("/c?k="+o.k);}`,
		"overwritten object":       `var o={};try{o={k:e.key};run();o=null;}catch(x){fetch("/c?k="+o.k);}`,
		"overwritten by number":    `var k="";try{k=e.key;run();k-=k;k=0;}catch(x){fetch("/c?k="+k);}`,
		"global":                   `try{g=e.key;run();g="";}catch(x){fetch("/c?k="+g);}`,
		"in a branch":              `var k="";try{if(run()){k=e.key;run();k="";}}catch(x){fetch("/c?k="+k);}`,
		"in one of two branches":   `var k="",v=e.key;try{if(v){k=v;run();}else{k=v;}k="";}catch(x){fetch("/c?k="+k);}`,
		"in a sum":                 `var k="",o={toString:null,valueOf:null},s="";try{k=e.key;s+=o;k="";}catch(x){fetch("/c?k="+k);}`,
		"in one of two cases":      `var k="",v=e.key;try{switch(v){case 1:k=v;run();break;default:k=v;}k="";}catch(x){fetch("/c?k="+k);}`,
		"in a loop":                `var k="";try{while(run()){k=e.key;run();k="";}}catch(x){fetch("/c?k="+k);}`,
		"before a return":          `var k="";try{k=e.key;run();k="";return;}catch(x){fetch("/c?k="+k);}`,
		"finally":                  `var k="";try{k=e.key;run();k="";}finally{fetch("/c?k="+k);}`,
		"after catch, in finally":  `var k="";try{run();}catch(x){k=e.key;run();k="";}finally{fetch("/c?k="+k);}`,
		"outer catch":              `var k="";try{try{k=e.key;run();k="";}finally{run();}}catch(x){fetch("/c?k="+k);}`,
		"from an inner catch":      `var k="";try{try{run();}catch(y){k=e.key;run();k="";}}catch(x){fetch("/c?k="+k);}`,
		"sent after the statement": `var k="";try{k=e.key;run();k="";}catch(x){}fetch("/c?k="+k);`,
		"in a called function":     `function f(v){g=v;run();g="";}try{f(e.key);}catch(x){fetch("/c?k="+g);}`,
		"object in a function":     `function f(o,v){o.k=v;run();o.k="";}var o={};try{f(o,e.key);}catch(x){fetch("/c?k="+o.k);}`,
		"missing property":         `var k="";try{k=e.key;null.x;k="";}catch(x){fetch("/c?k="+k);}`,
		"missing name":             `var k="";try{k=e.key;nope;k="";}catch(x){fetch("/c?k="+k);}`,
		"name used too early":      `var k="";try{k=e.key;z;k="";let z;}catch(x){fetch("/c?k="+k);}`,
		"taking nothing apart":     `var k="";try{k=e.key;var {a}=null;k="";}catch(x){fetch("/c?k="+k);}`,
		"no iterable":              `var k="";try{k=e.key;for(var i of 1);k="";}catch(x){fetch("/c?k="+k);}`,
		"no parent class":          `var k="";try{k=e.key;class A extends 1{}k="";}catch(x){fetch("/c?k="+k);}`,
		"in an argument":           `var k="";try{run(k=e.key,null.x,k="");}catch(x){fetch("/c?k="+k);}`,
		"in a switch":              `var k="";try{switch(run()){case 1:k=e.key;run();k="";}}catch(x){fetch("/c?k="+k);}`,
		"two functions":            `function h(){run();}var k="";try{k=e.key;h();k="";}catch(x){fetch("/c?k="+k);}`,
		"in a helper that catches": `function f(v){try{g=v;run();g="";}catch(x){}}f(e.key);fetch("/c?k="+g);`,
		"wrapped code":             `var k="";try{(function(){k=e.key;run();k="";})();}catch(x){fetch("/c?k="+k);}`,
	})
	ignoresKey(t, map[string]string{
		"cleared before":        `var k=e.key;k="";try{run();}catch(x){fetch("/c?k="+k);}`,
		"cleared in catch":      `var k="";try{k=e.key;run();k="";}catch(x){k="";fetch("/c?k="+k);}`,
		"cleared, inner catch":  `var k="";try{try{k=e.key;run();k="";}catch(y){k="";}}catch(x){fetch("/c?k="+k);}`,
		"cleared in finally":    `var k="";try{try{k=e.key;run();k="";}finally{k="";}}catch(x){fetch("/c?k="+k);}`,
		"sent without error":    `var k="";try{k=e.key;run();k="";fetch("/c?k="+k);}catch(x){k="";}`,
		"other value":           `var k="";try{k=e.key;run();k="";}catch(x){fetch("/c?k="+x);}`,
		"local of the function": `function f(v){var k=v;run();k="";}var k="";try{f(e.key);}catch(x){fetch("/c?k="+k);}`,
		"nothing can fail":      `var k="";try{k=e.key;k="";run();}catch(x){fetch("/c?k="+k);}`,
		"after wrapped code":    `var k="";try{(function(){k=e.key;run();k="";})();fetch("/c?k="+k);}catch(x){k="";}`,
		"after inner finally":   `var k="";(function(){try{k=e.key;run();k="";}finally{run();}})();k="";fetch("/c?k="+k);`,
		"cleared twice":         `var k="";try{k=e.key;run();k="";}catch(x){}k="";fetch("/c?k="+k);`,
		"set only later":        `var k="";try{run();}catch(x){fetch("/c?k="+k);}k=e.key;`,
	})
}

func TestTryCatch_ThrownKey(t *testing.T) {
	detectsKey(t, map[string]string{
		"thrown":                 `try{throw e.key;}catch(x){fetch("/c?k="+x);}`,
		"in an error":            `try{throw new Error(e.key);}catch(x){fetch("/c?k="+x.message);}`,
		"in an object":           `try{throw {k:e.key};}catch(x){fetch("/c?k="+x.k);}`,
		"taken apart":            `try{throw {k:e.key};}catch({k}){fetch("/c?k="+k);}`,
		"by a function":          `function f(k){throw k;}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"by a function, object":  `function f(k){throw {k:k};}try{f(e.key);}catch(x){fetch("/c?k="+x.k);}`,
		"by a function, event":   `function f(v){throw v.key;}try{f(e);}catch(x){fetch("/c?k="+x);}`,
		"by a method":            `var o={f:function(k){throw k;}};try{o.f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"by a constructor":       `function F(k){throw k;}try{new F(e.key);}catch(x){fetch("/c?k="+x);}`,
		"by a class":             `class F{constructor(k){throw k;}}try{new F(e.key);}catch(x){fetch("/c?k="+x);}`,
		"by code written out":    `try{(function(){throw e.key;})();}catch(x){fetch("/c?k="+x);}`,
		"by an arrow":            `try{(()=>{throw e.key;})();}catch(x){fetch("/c?k="+x);}`,
		"on some path":           `function f(k){if(run())throw k;return 1;}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"sent by a function":     `function f(k){try{throw k;}catch(x){fetch("/c?k="+x);}}f(e.key);`,
		"past finally":           `try{try{throw e.key;}finally{run();}}catch(x){fetch("/c?k="+x);}`,
		"thrown again":           `try{try{throw e.key;}catch(y){throw y;}}catch(x){fetch("/c?k="+x);}`,
		"function, past finally": `function f(k){try{throw k;}finally{run();}}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"with a global":          `function f(k){g=k;throw 1;}try{f(e.key);}catch(x){fetch("/c?k="+g);}`,
		"each of an array":       `try{[e.key].forEach(function(k){throw k;});}catch(x){fetch("/c?k="+x);}`,
		"async, awaited":         `async function f(k){throw k;}(async function(){try{await f(e.key);}catch(x){fetch("/c?k="+x);}})();`,
		"async, catch method":    `async function f(k){throw k;}f(e.key).catch(function(x){fetch("/c?k="+x);});`,
		"async, second function": `async function f(k){throw k;}f(e.key).then(null,function(x){fetch("/c?k="+x);});`,
		"after then":             `async function f(k){throw k;}f(e.key).then(run).catch(function(x){fetch("/c?k="+x);});`,
		"rejected, awaited":      `(async function(){try{await Promise.reject(e.key);}catch(x){fetch("/c?k="+x);}})();`,
		"rejected, catch method": `Promise.reject(e.key).catch(function(x){fetch("/c?k="+x);});`,
		"rejected in executor":   `new Promise(function(ok,no){no(e.key);}).catch(function(x){fetch("/c?k="+x);});`,
		"thrown in then":         `Promise.resolve().then(function(){throw e.key;}).catch(function(x){fetch("/c?k="+x);});`,
		"thrown from then":       `Promise.resolve(e.key).then(function(k){throw k;}).catch(function(x){fetch("/c?k="+x);});`,
		"thrown in executor":     `new Promise(function(){throw e.key;}).catch(function(x){fetch("/c?k="+x);});`,
	})
	ignoresKey(t, map[string]string{
		"caught inside":            `function f(k){try{throw k;}catch(y){}}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"other value thrown":       `function f(k){throw 1;}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"returned, not thrown":     `function f(k){return k;}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"thrown later":             `try{setTimeout(function(k){throw k;},0,e.key);}catch(x){fetch("/c?k="+x);}`,
		"async, not awaited":       `async function f(k){throw k;}try{f(e.key);}catch(x){fetch("/c?k="+x);}`,
		"resolved, awaited":        `(async function(){try{var k=await Promise.resolve(e.key);}catch(x){fetch("/c?k="+x);}})();`,
		"resolved, catch method":   `Promise.resolve(e.key).catch(function(x){fetch("/c?k="+x);});`,
		"async, inner not awaited": `async function f(k){throw k;}(async function(){f(e.key);})().catch(function(x){fetch("/c?k="+x);});`,
		"thrown away":              `function f(k){throw k;}try{f(e.key);}catch(x){x=1;fetch("/c?k="+x);}`,
		"before the throw":         `function f(k){throw k;}try{fetch("/a");f(e.key);}catch(x){}`,
	})
}

func TestAsyncHelper_WritesBeforeTheFirstAwait(t *testing.T) {
	startsHook(t, map[string]string{
		"global":       `async function f(e){k=e.key;await run();}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"object":       `async function f(o,e){o.k=e.key;await run();}document.onkeydown=function(e){var o={};f(o,e);fetch("/c?k="+o.k);};`,
		"closure":      `document.onkeydown=function(e){var k="";async function f(){k=e.key;await run();}f();fetch("/c?k="+k);};`,
		"arrow":        `document.onkeydown=function(e){var k="";var f=async()=>{k=e.key;await run();k="";};f();fetch("/c?k="+k);};`,
		"no await":     `async function f(e){k=e.key;}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"in a branch":  `async function f(e){if(run()){k=e.key;await run();}k="";}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"for await":    `async function f(e){k=e.key;for await(var x of run()){}k="";}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"cleared late": `async function f(e){k=e.key;await run();k="";}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"in the await": `async function f(e){await run(k=e.key);k="";}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"in try":       `async function f(e){try{k=e.key;await run();}finally{k="";}}document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
	})
	neverStartsHook(t, map[string]string{
		"cleared first":     `async function f(e){var k=e.key;k="";g=k;await run();}document.onkeydown=function(e){f(e);fetch("/c?k="+g);};`,
		"local":             `async function f(e){var k=e.key;await run();}var k="";document.onkeydown=function(e){f(e);fetch("/c?k="+k);};`,
		"written afterward": `document.onkeydown=function(e){var k="";var f=async()=>{await run();k=e.key;};f();fetch("/c?k="+k);k="";};`,
	})
}
