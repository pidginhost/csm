package jstaint

import (
	"cmp"
	"maps"
	"reflect"
	"slices"
	"unsafe"

	"github.com/tdewolff/parse/v2/js"
)

// A callback, and an async function after its first await, goes on in a state of
// its own. The caller's state then gets the objects in the result. The two states
// name their objects independently, so an object of one can be any object of the
// other that the same place in the code made, unless their numbers rule that out.
// The result then refers to all of these and to a copy with what is new, which
// has a name of its own. A write to an object of the caller leaves the copy alone.

// origin is a call or an allocation within a call.
type origin struct {
	within int
	call   js.INode
	fn     *funcInfo
	alloc  int
}

// number returns the number of an origin. An object that the analysis makes twice,
// because it runs an async function twice, has one number. Objects with different
// numbers are different ones.
func (a *analysis) number(o origin) int {
	n, ok := a.numbers[o]
	if !ok {
		n = len(a.numbers) + 1
		a.numbers[o] = n
	}
	return n
}

// resultSites is added to an allocation site to name the copies.
const resultSites = 1 << 27

// otherSite returns the site of the copies for a site, and the other way round.
func otherSite(site int) int { return site ^ resultSites }

func isResultSite(site int) bool { return site >= resultSites || site < -resultSites }

// adopt adds what v refers to in src and returns v as s calls it.
func (s *state) adopt(src *state, v value) value {
	if len(v.allocs) == 0 {
		return v
	}
	ids := reachableAllocs(src, []value{v}, pmap[*object]{})
	slices.SortFunc(ids, func(x, y allocID) int { return cmp.Compare(heapKey(x), heapKey(y)) })
	copies, taken := map[allocID]allocID{}, map[int]bool{}
	changed := s.changedAllocs(src, ids)
	for _, id := range ids {
		site := id.site
		if !isResultSite(site) {
			site = otherSite(site)
		}
		switch {
		case !changed[id]:
		case src.object(id).last == 0:
			copies[id] = id
		case id.summary || taken[site]:
			copies[id] = allocID{site: site, summary: true}
		default:
			s.promoteCurrent(site)
			copies[id], taken[site] = allocID{site: site}, true
		}
	}
	names := map[allocID]allocSet{}
	for _, id := range ids {
		for _, name := range s.namesOf(src, id) {
			names[id] = names[id].with(name)
		}
		if to, ok := copies[id]; ok {
			names[id] = names[id].with(to)
		}
	}
	// Many values share one set. src keeps the sets, so an address stays taken.
	known := map[unsafe.Pointer]allocSet{}
	renamed := func(v value) value {
		if len(v.allocs) == 0 {
			return v
		}
		key := reflect.ValueOf(v.allocs).UnsafePointer()
		refs, ok := known[key]
		if !ok {
			refs = allocSet{}
			for ref := range v.allocs {
				*s.work += len(names[ref])
				maps.Copy(refs, names[ref])
			}
			refs = s.vars.intern(refs)
			known[key] = refs
		}
		v.allocs = refs
		return v
	}
	for _, id := range ids {
		to, ok := copies[id]
		if !ok {
			continue
		}
		o := src.object(id).clone()
		*s.work += o.size()
		o.proto = renamed(o.proto)
		o.fields.change(s.vars, s.work, renamed)
		o.elem, o.wild, o.wildReq, o.all = renamed(o.elem), renamed(o.wild), renamed(o.wildReq), nil
		s.addObject(to, o)
	}
	return renamed(v)
}

// namesOf returns what s may call the object that src calls id.
func (s *state) namesOf(src *state, id allocID) []allocID {
	o := src.object(id)
	if o == nil || o.last == 0 {
		return []allocID{id}
	}
	var out []allocID
	for _, site := range []int{id.site, otherSite(id.site)} {
		for _, name := range []allocID{{site: site}, {site: site, summary: true}} {
			if x := s.object(name); x != nil && x.first <= o.last && o.first <= x.last {
				out = append(out, name)
			}
		}
	}
	return out
}

// changedAllocs returns those of ids that are new or have changed in src, and all
// that lead to one of them.
func (s *state) changedAllocs(src *state, ids []allocID) map[allocID]bool {
	changed, leading := map[allocID]bool{}, map[allocID][]allocID{}
	var stack []allocID
	for _, id := range ids {
		o := src.object(id)
		if o == nil {
			continue
		}
		*s.work += o.size()
		note := func(v value) bool {
			for ref := range v.allocs {
				if in := leading[ref]; len(in) == 0 || in[len(in)-1] != id {
					leading[ref] = append(in, id)
				}
			}
			return false
		}
		anyValue(o.fields, s.work, note)
		for _, v := range []value{o.proto, o.elem, o.wild, o.wildReq} {
			note(v)
		}
		if !slices.ContainsFunc(s.namesOf(src, id), func(name allocID) bool { return s.object(name) == o }) {
			stack = append(stack, id)
		}
	}
	for len(stack) != 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !changed[id] {
			changed[id] = true
			stack = append(stack, leading[id]...)
		}
	}
	return changed
}

// setAside gives the objects that v leads to the names of copies, so that code
// which makes others in the same place does not mix them up. It returns v.
func (s *state) setAside(v value) value {
	h := s.hold(v)
	for _, id := range reachableAllocs(s, []value{v}, pmap[*object]{}) {
		if o := s.object(id); o != nil && o.last != 0 && !id.summary && !isResultSite(id.site) {
			s.promoteCurrent(otherSite(id.site))
			s.rename(id, allocID{site: otherSite(id.site)})
		}
	}
	return s.release(h)
}
