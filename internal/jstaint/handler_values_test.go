package jstaint

import (
	"strings"
	"testing"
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
		`const o={value:e.key,toJSON(){return "fixed"}}; use(JSON.stringify(o))`,
		`const k=e.key; class Item{toString(){return k}}; use([new Item()])`,
	} {
		t.Run(body, func(t *testing.T) {
			source := `const target={}; target.onkeydown=e=>{` + strings.Replace(body, "use(", `fetch("/fixture"+`, 1) + `}`
			requireWorkLimit(t, Analyze(t.Context(), []byte(source)))
		})
	}
	mustNotDetect(t, `const target={}; target.onkeydown=e=>{const o={toJSON(){return "ok"}}; fetch("/fixture"+JSON.stringify(o))}`)
	mustNotDetect(t, `const target={}; target.onkeydown=e=>{const o={toString(){return e.key}}; fetch("/fixture"+JSON.stringify(o))}`)
}
