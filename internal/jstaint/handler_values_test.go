package jstaint

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2/js"
)

// Use an inert receiver so these are only syntax for the analyzer.
func TestKeyEventNameValues(t *testing.T) {
	const handler = `const target={}; function h(e){fetch("/fixture",{body:e.key})} `
	for _, registration := range []string{
		`const n="keydown"; target.addEventListener(n,h)`,
		`let n="onkeyup"; target[n]=h`,
		`target.addEventListener("key"+"press",h)`,
		`target["onke"+"ydown"]=h`,
		`const a="u", b="p"; target.addEventListener("ke"+"y"+a+b,h)`,
		`let n="on"; n+="key"; target[n+"press"]=h`,
		`let n=""; n+="key"; n+="up"; target.addEventListener(n,h)`,
		`const sep=""; target[["on","","key","down"].join(sep)]=h`,
		`target.addEventListener(["ke","","yup"].join(""),h)`,
		`const parts=["on","key","up"]; target[parts.join("")]=h`,
		`const parts=["key","up"]; parts.toString=()=>"click"; target.addEventListener(parts.join(""),h)`,
		`const parts=["key","up"]; target.addEventListener(parts.join.call(parts,""),h)`,
		`const parts=["keyup"]; target.addEventListener(parts.pop(),h)`,
		`const names=["keydown","click"]; names.pop(); target.addEventListener(names[0],h)`,
		`const names=["click","keyup","load"]; names.pop(); target.addEventListener(names[1],h)`,
		`const n="keydown"; target.addEventListener.call(target,n,h)`,
		`const n="keydown"; target.addEventListener(n,h,...[])`,
		`target.addEventListener("key".concat("down"),h)`,
		"const n='down'; target.addEventListener(`key${n}`,h)",
	} {
		t.Run(registration, func(t *testing.T) {
			got := analyzeSrc(t, handler+registration)
			if got.TotalResults != 1 || len(got.Results) != 1 || got.Results[0].Source != "e.key" || got.Results[0].Sink != sinkFetchBody {
				t.Fatalf("want one flow from the handler parameter to the body, got %+v", got)
			}
		})
	}
	for _, registration := range []string{
		`let n="keydown"; n="click"; target.addEventListener(n,h)`,
		`const n="onKeyDown"; target[n]=h`,
		`const n="keydown"; {const n="click"; target.addEventListener(n,h)}`,
		`const n="keydown"; target.removeEventListener(n,h)`,
		`const n="keydown"; target[["on",n].join("-")]=h`,
		`const parts=["key","up"]; parts.pop(); target.addEventListener(parts.join(""),h)`,
		`const names=["click","keyup"]; names.pop(); target.addEventListener(names[1],h)`,
		`const names=[]; names.push("keyup"); names.pop(); target.addEventListener(names.pop(),h)`,
		`const parts=["key","up"]; parts.length=1; target.addEventListener(parts.join(""),h)`,
		`target.addEventListener(["key","up"].join(...""),h)`,
		`const n="keydown"; target.addEventListener(...n,h)`,
		`const n="keydown"; target.addEventListener.call(..."ab",n,h)`,
	} {
		t.Run(registration, func(t *testing.T) { mustNotDetect(t, handler+registration) })
	}
}

func TestKeyEventTemplateBounds(t *testing.T) {
	raw := []byte(strings.Repeat(`\n`, 16*maxKnownText))
	for _, names := range []bool{false, true} {
		a := analysis{names: names}
		var got nameState
		allocs := testing.AllocsPerRun(25, func() { got = a.templatePart(raw) })
		if got != (nameState{}) || allocs != 0 {
			t.Errorf("names=%v: oversized template fragment retained %+v and allocated %.1f times", names, got, allocs)
		}
	}
}

func TestKeyInExplicitArrayJoin(t *testing.T) {
	const handler = `const target={}; target.onkeyup=e=>{`
	r := firstResult(t, handler+`const a=[e.key]; a.toString=()=>"fixed"; fetch("/fixture",{body:a.join("")})}`)
	if r.Source != "e.key" || r.Sink != sinkFetchBody {
		t.Fatalf("explicit join must use the element, got %+v", r)
	}
	for _, src := range []string{
		`const a=[{toString(){return e.key}}]; fetch("/fixture",{body:a.join("")})}`,
		`const a=[]; a.toString=()=>e.key; a.push(a); fetch("/fixture",{body:a.join("")})}`,
	} {
		requireWorkLimit(t, Analyze(t.Context(), []byte(handler+src)))
	}
}

func TestSplitEventNameAdmission(t *testing.T) {
	for _, name := range []string{"keydown", "keypress", "keyup", "onkeydown", "onkeypress", "onkeyup"} {
		for split := 1; split < len(name); split++ {
			src := []byte(`const name="` + name[:split] + `" + '` + name[split:] + `'; fetch("/fixture")`)
			if !isCandidate(src) {
				t.Errorf("split %q at %d was filtered out", name, split)
			}
		}
	}
	src := []byte(`const n="key" + "up"; fetch("/fixture")`)
	if allocs := testing.AllocsPerRun(100, func() { isCandidate(src) }); allocs != 0 {
		t.Fatalf("split event filter allocated %.1f times per call", allocs)
	}
	if isCandidate([]byte(`const n="key" + "board"; fetch("/fixture")`)) ||
		isCandidate([]byte(`const n="key" + "up";`)) {
		t.Fatal("admitted a different name or a file without a sink")
	}
}

func TestKeyInDictionaryWithoutPrototype(t *testing.T) {
	const start = `const target={}; target.onkeyup=e=>{const box=Object.create((null)); box.k=e.key;`
	const send = `fetch("/fixture",{body:box.k})}`
	r := firstResult(t, start+send)
	if r.Source != "e.key" || r.Sink != sinkFetchBody {
		t.Fatalf("unexpected dictionary flow: %+v", r)
	}
	mustNotDetect(t, start+`box.k="fixed";`+send)
	mustNotDetect(t, `const Object={create(){return null}};`+start+send)
}

func TestKeyInImplicitObjectConversion(t *testing.T) {
	for _, body := range []string{
		`const o={toString(){return e.key}}; use(o)`,
		`const k=e.key; const o={toJSON(){return k}}; use(JSON.stringify(o))`,
		`const o={toJSON(){return e.key}}; use(JSON.stringify({child:o}))`,
		`const k=e.key; class Item{toString(){return k}}; use([new Item()])`,
		`const o={box:{v:e.key},toString(){return this.box.v}}; use(o)`,
		`const box={v:e.key}; const o={toJSON(){return box.v}}; use(JSON.stringify(o))`,
		`const k=e.key; const get=()=>k; const o={toString(){return get()}}; use(o)`,
		`class Item{toJSON(){return this.v}}; Item.prototype.v=e.key; use(JSON.stringify(new Item()))`,
		`const o={get v(){return e.key},toString(){return this.v}}; use(o)`,
		`const o={read(){return e.key},toString(){return this.read()}}; use(o)`,
		`const key=e.key; const o={read(){return key},toString(){return this.read()}}; use(o)`,
		`const name="key",box={event:e},o={toString(){return box.event[name]}}; use(o)`,
		`const box={v:e.key}; const get=()=>box.v; const o={toString(){return get()}}; use(o)`,
		`const k=e.key,read=()=>k,get=()=>read(); const o={toJSON(){return get()}}; use(JSON.stringify(o))`,
		`const box={v:e.key},get=()=>box.v,helper={read:get}; const o={toString(){return helper.read()}}; use(o)`,
		`const box={v:e.key}; class Helper{static read(){return box.v}} const o={toString(){return Helper.read()}}; use(o)`,
		`const box={v:e.key}; function helper(){} helper.read=()=>box.v; const o={toJSON(){return helper.read()}}; use(JSON.stringify(o))`,
	} {
		t.Run(body, func(t *testing.T) {
			source := `const target={}; target.onkeydown=e=>{` + strings.Replace(body, "use(", `fetch("/fixture"+`, 1) + `}`
			requireWorkLimit(t, Analyze(t.Context(), []byte(source)))
		})
	}
	mustNotDetect(t, `const target={}; target.onkeydown=e=>{const o={toJSON(){return "ok"}}; fetch("/fixture"+JSON.stringify(o))}`)
	mustNotDetect(t, `const target={}; target.onkeydown=e=>{const o={toString(){return e.key}}; fetch("/fixture"+JSON.stringify(o))}`)
}

// A conversion method can be missing on some path or return the same
// fields. Its presence must not hide the key that the object holds.
func TestKeyInObjectWithConversionMethod(t *testing.T) {
	for _, body := range []string{
		`const o={k:e.key,toJSON(){return {k:this.k}}}; use(JSON.stringify(o))`,
		`const o={k:e.key,toJSON(){return "fixed"}}; use(JSON.stringify(o))`,
		`class R{constructor(k){this.k=k} toJSON(){return {k:this.k}}}; use(JSON.stringify(new R(e.key)))`,
		`const o={k:e.key}; if(window.x) o.toJSON=()=>"ok"; use(JSON.stringify(o))`,
		`const o={k:e.key,toJSON:window.x?null:()=>"ok"}; use(JSON.stringify(o))`,
		`const a=[e.key]; if(window.x) a.toString=()=>"ok"; use(a)`,
	} {
		t.Run(body, func(t *testing.T) {
			mustDetectKey(t, `const target={}; target.onkeydown=e=>{`+strings.Replace(body, "use(", `fetch("/fixture"+`, 1)+`}`)
		})
	}
}

// The verdict must not depend on which listener the file registers first.
func TestKeyConversionInEarlierCallback(t *testing.T) {
	const key = `document.addEventListener("keydown",e=>{k+=e.key});`
	for _, send := range []string{
		`const o={toJSON(){return k}}; setInterval(()=>{fetch("/fixture",{body:JSON.stringify(o)})},1000);`,
		`const o={toString(){return k}}; setInterval(()=>{fetch("/fixture"+o)},1000);`,
		`class Log{toString(){return k}} const o=new Log(); addEventListener("beforeunload",()=>{navigator.sendBeacon("/fixture",""+o)});`,
	} {
		requireWorkLimit(t, Analyze(t.Context(), []byte(`let k="";`+send+key)))
		requireWorkLimit(t, Analyze(t.Context(), []byte(`let k="";`+key+send)))
	}
	mustNotDetect(t, `const o={toString(){return "ready"}}; setInterval(()=>{fetch("/fixture"+o)},1000); let k="";`+key)
}

// A sibling method that sends data cannot put a key into the text.
func TestKeyConversionOfSender(t *testing.T) {
	const enter = `document.addEventListener("keydown",e=>{if(e.key==="Enter")`
	mustNotDetect(t, `class Model{constructor(p){this.p=p} save(){return fetch(this.p,{body:JSON.stringify(this)})} toJSON(){return {p:this.p}}}
		const m=new Model("/fixture");`+enter+` m.save()});`)
	mustNotDetect(t, `class Client{constructor(p){this.p=p} send(){return fetch(this.p)} toString(){return "client "+this.p}}
		const m=new Client("/fixture");`+enter+` {console.log("using "+m); m.send()}});`)
	mustDetectKey(t, `class Model{constructor(p){this.p=p} save(){return fetch(this.p,{body:JSON.stringify(this)})} toJSON(){return {p:this.p}}}
		document.addEventListener("keydown",e=>{new Model(e.key).save()});`)
}

// A callback inside the method can read the event or add the listener.
func TestKeyConversionNestedCallback(t *testing.T) {
	const handler = `const target={}; target.onkeydown=e=>{const o={toString(){return `
	for _, body := range []string{
		`[0].map(()=>event.key).join("")`,
		`[0].map(()=>[0].map(()=>window.event.key))[0][0]`,
		`[0].forEach(()=>{target.onkeyup=x=>handle(x)}),"ok"`,
	} {
		requireWorkLimit(t, Analyze(t.Context(), []byte(handler+body+`}}; fetch("/fixture"+o)}`)))
	}
}

// The popped element may have been the one that made the array cyclic.
func TestKeyBesidePoppedSelfReference(t *testing.T) {
	mustDetectKey(t, `const target={}; target.onkeydown=e=>{const a=[e.key,0]; a[1]=a; a.pop(); fetch("/fixture"+JSON.stringify(a))}`)
	mustDetectKey(t, `const target={}; target.onkeydown=e=>{const a=[e.key]; a.push(a); a.pop(); fetch("/fixture"+JSON.stringify(a))}`)
	mustNotDetect(t, `const target={}; target.onkeydown=e=>{const a=[e.key]; a.push(a); fetch("/fixture"+JSON.stringify(a))}`)
}

func TestKeyOverwrittenAfterPop(t *testing.T) {
	const start = `const target={}; target.onkeydown=e=>{const a=[{k:e.key},1]; a.pop();`
	mustNotDetect(t, start+`a[0].k="x"; fetch("/fixture"+a[0].k)}`)
	mustDetectKey(t, start+`fetch("/fixture"+a[0].k)}`)
}

func TestKeyUnrelatedObjectConversion(t *testing.T) {
	const inside = `const target={}; target.onkeydown=e=>{if(e.key==="Escape") close();`
	mustNotDetect(t, inside+`const o={toString(){return "ready"}}; fetch("/fixture"+o)}`)
	mustNotDetect(t, inside+`const lang="en"; const o={toJSON(){return lang}}; fetch("/fixture"+JSON.stringify(o))}`)
	mustNotDetect(t, inside+`const a=()=>b(false),b=x=>x?a():"ok"; const o={toString(){return b(true)}}; fetch("/fixture"+o)}`)
	mustNotDetect(t, inside+`class Helper{static read(){return "ready"}} const o={toString(){return Helper.read()}}; fetch("/fixture"+o)}`)
	const handler = `const target={}; target.onkeydown=e=>{const key=e.key; if(key==="Escape") close()}; `
	for _, body := range []string{
		`const o={toString(){return "ready"}}; fetch("/fixture"+o)`,
		`const lang="en"; const o={toJSON(){return lang}}; fetch("/fixture"+JSON.stringify(o))`,
		`class Label{toString(){return this.name}}; const o=new Label(); o.name="label"; fetch("/fixture"+[o])`,
		`const o={toString(){target.addEventListener("load",ready); return "ready"}}; fetch("/fixture"+o)`,
	} {
		t.Run(body, func(t *testing.T) {
			mustNotDetect(t, handler+body)
		})
	}
}

func TestKeyConversionBeforeEvent(t *testing.T) {
	// The static table is larger than the closure walk can prove clean,
	// but the conversion runs before any keyboard event can reach it.
	const early = `const label={toString(){return table.length}}; fetch("/fixture"+label);`
	const later = `const target={}; target.onkeyup=e=>{if(e.key==="Escape") close()}`
	table := "const table=[" + strings.Repeat("{},", maxHeldObjects+1) + "];"
	mustNotDetect(t, table+early+later)
	const registration = `const target={}; const o={toString(){target.onkeyup=e=>handle(e.key); return "ok"}}; fetch("/fixture"+o)`
	requireWorkLimit(t, Analyze(t.Context(), []byte(registration)))
}

func TestKeyConversionHelperLimit(t *testing.T) {
	const start = `const target={}; target.onkeyup=e=>{const box={v:e.key}; let read=()=>box.v;`
	const end = `const o={toString(){return read()}}; fetch("/fixture"+o)}`
	// Each block gives the next helper a distinct binding.
	source := start + strings.Repeat("{const prev=read; read=()=>prev()}", maxKeyNesting+1) + end
	requireWorkLimit(t, Analyze(t.Context(), []byte(source)))

	inert := func(depth int) string {
		var b strings.Builder
		b.WriteString(`const target={}; target.onkeyup=e=>{const f1=()=>"ready";`)
		for i := 2; i <= depth; i++ {
			fmt.Fprintf(&b, "const f%d=()=>f%d();", i, i-1)
		}
		fmt.Fprintf(&b, `const o={toString(){return f%d()}}; fetch("/fixture"+o)}`, depth)
		return b.String()
	}
	mustNotDetect(t, inert(maxKeyNesting))
	requireWorkLimit(t, Analyze(t.Context(), []byte(inert(maxKeyNesting+1))))
}

// Methods in a bundle often close over the same library. Each check of
// the receiver needs one walk of that binding, even through aliases.
func TestKeyConversionSharedBinding(t *testing.T) {
	a := analysis{ctx: t.Context(), budget: &resourceBudget{}, funcs: &funcTable{}, vars: newVarNumbers()}
	st := emptyState(&a.budget.work, a.vars)
	shared := &js.Var{Decl: js.VariableDecl}
	alias := &js.Var{Link: shared}
	id := allocID{site: 1}
	st.addObject(id, &object{})
	st.setEnv(shared, value{allocs: allocSet{id: true}})
	method := func(n int, v *js.Var) *funcInfo {
		body := &js.BlockStmt{}
		body.Undeclared = js.VarArray{v}
		return &funcInfo{id: n, body: body}
	}
	first := method(1, shared)
	both := value{fns: funcSet{first, method(2, alias)}}
	measure := func(v value) int {
		before := a.budget.work
		if a.relevantValues(st, []value{v}, true) {
			t.Fatal("inert library treated as a key or sender")
		}
		return a.budget.work - before
	}
	single := value{fns: funcSet{first}}
	measure(single) // Populate the shared object's field cache.
	one := measure(single)
	// Charge the second method and its reference, without revisiting
	// the shared object.
	if extra := measure(both) - one; extra != 2 {
		t.Errorf("additional work for one method and one shared binding = %d, want 2", extra)
	}
	st.setEnv(shared, value{host: hostKeyEvent})
	if !a.relevantValues(st, []value{both}, true) {
		t.Fatal("a later conversion missed the captured keyboard event")
	}
}

func mustDetectKey(t *testing.T, src string) {
	t.Helper()
	if got := analyzeSrc(t, src); len(got.Results) == 0 {
		t.Fatalf("no flow detected: %v (%s)", got.Status, got.Reason)
	}
}
