package jstaint

// fieldMap holds the named properties of an object. The versions of an object
// share what they have in common, so a version costs what was changed in it and
// not all of its properties.
type fieldMap struct {
	tree      pmap[*field]
	hasGetter bool
	// names numbers the names. It is nil until the object gets a property.
	names map[string]uint32
}

// field is a property. It never changes, because versions share it.
type field struct {
	name  string
	value value
	// must is set when the object has the property on every path.
	must bool
}

// get returns the property, or nil.
func (m fieldMap) get(name string) *field {
	key, ok := m.names[name]
	if !ok {
		return nil
	}
	f, _ := m.tree.get(key)
	return f
}

// value returns the value of the property, which is empty when there is none.
func (m fieldMap) value(name string) value {
	if f := m.get(name); f != nil {
		return f.value
	}
	return value{}
}

// all visits the properties, for a range loop.
func (m fieldMap) all(yield func(string, *field) bool) { visitFields(m.tree.root, yield) }

func visitFields(n *pnode[*field], yield func(string, *field) bool) bool {
	for ; n != nil; n = n.right {
		if n.bit == 0 {
			return yield(n.val.name, n.val)
		}
		if !visitFields(n.left, yield) {
			return false
		}
	}
	return true
}

func (m *fieldMap) set(vars *varNumbers, name string, v value, must bool) {
	m.names = vars.names
	m.hasGetter = m.hasGetter || len(v.getters) != 0
	key, ok := m.names[name]
	if !ok {
		key = uint32(len(m.names)) // #nosec G115 -- bounded by the source size
		m.names[name] = key
	}
	v.allocs = vars.intern(v.allocs)
	old, _ := m.tree.get(key)
	if f := vars.field(old, name, v, must); f != old {
		m.tree = m.tree.set(key, f)
	}
}

func (m *fieldMap) del(name string) {
	if key, ok := m.names[name]; ok {
		m.tree = m.tree.del(key)
	}
}

// change replaces the value of every property.
func (m *fieldMap) change(vars *varNumbers, work *int, next func(value) value) {
	p := pmerge[*field]{work: work}
	m.tree.root = p.only(m.tree.root, func(_ uint32, f *field) (*field, bool) {
		return vars.field(f, f.name, next(f.value), f.must), true
	})
}

// field returns old with these contents, which is old itself when they are the same.
func (x *varNumbers) field(old *field, name string, v value, must bool) *field {
	if old != nil && old.must == must && valueEqual(old.value, v) {
		return old
	}
	x.fields++
	return &field{name: name, value: v, must: must}
}

// mergeFields merges the properties of two versions of an object. A property that
// one of them lacks can be what was written there under an unknown name.
func mergeFields(a, b *object, vars *varNumbers, work *int) fieldMap {
	one := func(other *object) func(uint32, *field) (*field, bool) {
		return func(_ uint32, f *field) (*field, bool) {
			v := f.value
			if other.wildMay || other.elemMay && isArrayIndexName(f.name) {
				fallback, _ := getField(other, fieldKeyOfName(f.name))
				v = joinValue(v, fallback, vars, work)
			}
			return vars.field(f, f.name, v, false), true
		}
	}
	p := pmerge[*field]{work: work, onlyA: one(b), onlyB: one(a), both: func(_ uint32, x, y *field) (*field, bool) {
		v, must := joinValue(x.value, y.value, vars, work), x.must && y.must
		if y.must == must && valueEqual(y.value, v) {
			return y, true
		}
		return vars.field(x, x.name, v, must), true
	}}
	return fieldMap{tree: p.merge(a.fields.tree, b.fields.tree), names: vars.names, hasGetter: a.fields.hasGetter || b.fields.hasGetter}
}
