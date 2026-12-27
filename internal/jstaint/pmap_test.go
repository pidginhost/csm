package jstaint

import (
	"context"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

func pmapContents(m pmap[*int]) map[uint32]*int {
	got := map[uint32]*int{}
	last := int64(-1)
	m.each(func(k uint32, v *int) {
		if int64(k) <= last {
			panic("entries out of key order")
		}
		last = int64(k)
		got[k] = v
	})
	return got
}

func samePointers(a, b map[uint32]*int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// The tree must agree with an ordinary map after any history, and an update
// must not reach a copy taken before it.
func TestPmapMatchesMap(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	keys := []uint32{0, 1, 2, 3, 7, 8, 1 << 20, 1<<20 | 1, 1 << 31, 1<<32 - 1}
	key := func() uint32 {
		if r.Intn(2) == 0 {
			return keys[r.Intn(len(keys))]
		}
		return uint32(r.Intn(64))
	}
	for range 500 {
		var m pmap[*int]
		model := map[uint32]*int{}
		type copied struct {
			m     pmap[*int]
			model map[uint32]*int
		}
		var copies []copied
		for range r.Intn(80) {
			k := key()
			if r.Intn(3) == 0 {
				m = m.del(k)
				delete(model, k)
			} else {
				v := new(int)
				m = m.set(k, v)
				model[k] = v
			}
			if r.Intn(10) == 0 {
				kept := map[uint32]*int{}
				for k, v := range model {
					kept[k] = v
				}
				copies = append(copies, copied{m, kept})
			}
		}
		if !samePointers(pmapContents(m), model) {
			t.Fatal("tree differs from the map")
		}
		for k, want := range model {
			if got, ok := m.get(k); !ok || got != want {
				t.Fatalf("get(%d) = %v, %v", k, got, ok)
			}
		}
		for _, c := range copies {
			if !samePointers(pmapContents(c.m), c.model) {
				t.Fatal("a later update changed an earlier copy")
			}
			work := 0
			equal := pmapEqual(m, c.m, func(a, b *int) bool { return a == b }, &work)
			if equal != samePointers(model, c.model) {
				t.Fatalf("pmapEqual = %v for %v and %v", equal, model, c.model)
			}
			// Keep entries of one side when the key is even; both sides pick b.
			even := func(k uint32, v *int) (*int, bool) { return v, k%2 == 0 }
			p := pmerge[*int]{work: &work, onlyA: even, both: func(_ uint32, _, b *int) (*int, bool) { return b, true }}
			want := map[uint32]*int{}
			for k, v := range model {
				if other, ok := c.model[k]; ok {
					want[k] = other
				} else if k%2 == 0 {
					want[k] = v
				}
			}
			for k, v := range c.model {
				if _, ok := model[k]; !ok {
					want[k] = v
				}
			}
			merged := p.merge(m, c.m)
			if !samePointers(pmapContents(merged), want) {
				t.Fatal("merge differs from the map merge")
			}
			var rebuilt pmap[*int]
			for k, v := range want {
				rebuilt = rebuilt.set(k, v)
			}
			if !pmapEqual(merged, rebuilt, func(a, b *int) bool { return a == b }, &work) {
				t.Fatal("equal contents have different trees")
			}
		}
	}
}

func TestPmapMergeSkipsSharedEntries(t *testing.T) {
	var m pmap[*int]
	for i := range uint32(10_000) {
		m = m.set(i, new(int))
	}
	work := 0
	p := pmerge[*int]{work: &work, both: func(_ uint32, _, b *int) (*int, bool) { return b, true }}
	p.merge(m, m.set(77, new(int)))
	if work > 64 {
		t.Fatalf("merging one changed entry visited %d nodes", work)
	}
}

// Every reference that rewriteAlloc must find is stored through a barrier that
// records its holder, so the index has to cover what a search of the state finds.
func TestHoldersCoverEveryReference(t *testing.T) {
	sources := map[string]string{
		"objects": `var o={a:{b:[{}]}},p=[o];function mk(x){return {x:x,y:[x]};}` +
			`document.onkeydown=function(e){for(var i=0;i<2;i++){var q=mk(o);p.push(q);p[c]=q;o={...q,z:mk(p)};q.k=e.key;}` +
			`var [r,...s]=p,{x,...w}=q;fetch("/c",{body:JSON.stringify(o)});};`,
		"parameters": `function f([a,...b],{c,...d},...g){return [a,b,c,d,g];}` +
			`document.onkeydown=function(e){var v=f([{},{}],{c:{},h:{}},{});v=f([v,v],{c:v,h:v},v);fetch(e.key);};`,
	}
	for name, src := range sources {
		t.Run(name, func(t *testing.T) {
			ast, err := js.Parse(parse.NewInputBytes([]byte(src)), js.Options{})
			if err != nil {
				t.Fatal(err)
			}
			a := newAnalysis(context.Background(), ast, &resourceBudget{})
			st := a.newState()
			a.flowExits = append(a.flowExits, nil)
			st = a.analyzeBlock(&ast.BlockStmt, st)
			for _, r := range a.discoverReachableRoots(ast) {
				st = a.analyzeBlock(r.fn.body, st)
			}
			refs := 0
			check := func(holder uint32, v value) {
				for ref := range v.allocs {
					refs++
					in, _ := st.holders.get(heapKey(ref))
					if _, ok := in.get(holder); !ok {
						t.Errorf("reference to %+v in holder %d is not listed", ref, holder)
					}
				}
			}
			st.env.each(func(k uint32, v *value) { check(varHolder(k), *v) })
			st.heap.each(func(k uint32, o *object) {
				for _, f := range o.fields.all {
					check(objectHolder(heapID(k)), f.value)
				}
				for _, v := range []value{o.elem, o.wild, o.wildReq} {
					check(objectHolder(heapID(k)), v)
				}
			})
			if refs < 5 {
				t.Fatalf("fixture holds only %d references", refs)
			}
		})
	}
}

// A bundle holds thousands of objects and calls thousands of small helpers. The
// cost of a call must not depend on how many objects the file has.
func TestAnalyze_ManyObjectsAndCallsComplete(t *testing.T) {
	var b strings.Builder
	b.WriteString("function mk(n){return {name:n};}")
	for i := range 4000 {
		n := strconv.Itoa(i)
		b.WriteString("var o" + n + "={a:1,b:2,c:3},m" + n + "=mk(1);")
	}
	b.WriteString(`document.onkeydown=function(e){fetch("/c?k="+e.key);};`)
	ctx, cancel := context.WithTimeout(context.Background(), limitDeadline(30*time.Second))
	defer cancel()
	if got := Analyze(ctx, []byte(b.String())); got.Status != StatusAnalyzed || got.TotalResults != 1 {
		t.Fatalf("got %v (%s) with %d flows, want one flow", got.Status, got.Reason, got.TotalResults)
	}
}

// A helper that is called again summarizes the object of its earlier call, also
// when that object is an argument of the new call.
func TestInterproc_ArgumentFromAnEarlierCallKeepsItsIdentity(t *testing.T) {
	firstResult(t, `function box(v){var b={};b.v=v;return b;}`+
		`document.onkeydown=function(e){var a=box("");a.v=e.key;var b=box(a);`+
		`fetch("/c",{body:JSON.stringify(b.v)});};`)
}
