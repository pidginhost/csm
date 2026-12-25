package cmsconfig

import (
	"errors"
	"maps"
	"strconv"
	"strings"
)

// ErrUndecidable means the file does not settle a value: it depends on the
// request or the environment, or on code this package does not follow.
var ErrUndecidable = errors.New("the configuration does not settle this value")

// maxString bounds a value built by repeated joining.
const maxString = 64 * 1024

type kind uint8

const (
	unset kind = iota // never set, or unset
	unknown
	null
	boolean
	integer
	text
	// location is a string that starts with a folder of the site. PHP resolves
	// links in it and CSM may not, so it can name a file but not be compared.
	location
	array
)

// Value is one PHP value. The zero Value is a name that is known to be unset.
type Value struct {
	kind kind
	s    string // text, or the path of a location
	n    int64  // integer, or 1 for true
	a    *table
	// base marks a location whose folder is not known; s is what follows it.
	base bool
}

// table is a PHP array. It is never changed once a Value refers to it.
type table struct {
	// items is keyed the way PHP does it: 1 and "1" are one key.
	items map[string]Value
	next  int64
	// noNext marks an array whose next free index depends on the PHP version
	// or the branch taken.
	noNext bool
	// open marks an array that may hold more than items.
	open bool
}

var unknownValue = Value{kind: unknown}

// String returns a PHP string.
func String(s string) Value { return Value{kind: text, s: s} }

// Path returns a string naming a place in the site. An empty path stands for
// a folder that is set but not known.
func Path(p string) Value { return Value{kind: location, s: p, base: p == ""} }

func intValue(n int64) Value { return Value{kind: integer, n: n} }

func boolValue(b bool) Value {
	if b {
		return Value{kind: boolean, n: 1}
	}
	return Value{kind: boolean}
}

// EmptyArray returns an array without elements.
func EmptyArray() Value { return Value{kind: array, a: &table{items: map[string]Value{}}} }

// Defined reports whether the value exists, null included, or may exist.
func (v Value) Defined() bool { return v.kind != unset }

// Set reports whether PHP's isset() holds, or may hold.
func (v Value) Set() bool { return v.kind != unset && v.kind != null }

// Text returns the value as PHP converts it to a string.
func (v Value) Text() (string, error) {
	switch v.kind {
	case unset, null:
		return "", nil
	case text:
		return v.s, nil
	case integer:
		return strconv.FormatInt(v.n, 10), nil
	case boolean:
		if v.n == 0 {
			return "", nil
		}
		return "1", nil
	}
	return "", ErrUndecidable
}

// Bool returns the value as PHP converts it to a boolean.
func (v Value) Bool() (bool, error) {
	switch v.kind {
	case unset, null:
		return false, nil
	case boolean, integer:
		return v.n != 0, nil
	case text:
		return v.s != "" && v.s != "0", nil
	case location:
		return true, nil
	case array:
		for _, item := range v.a.items {
			// A branch may have left out an item it did not settle.
			if item.kind != unknown {
				return true, nil
			}
		}
		if len(v.a.items) == 0 && !v.a.open {
			return false, nil
		}
	}
	return false, ErrUndecidable
}

// At returns the element below the given keys.
func (v Value) At(keys ...string) Value {
	for _, key := range keys {
		switch v.kind {
		case array:
			item, ok := v.a.items[key]
			if !ok && v.a.open {
				return unknownValue
			}
			v = item
		case unset, null:
			return Value{}
		default:
			return unknownValue
		}
	}
	return v
}

// arrayKey converts a key as PHP does. index is set for an integer key.
func arrayKey(v Value) (key string, index int64, isIndex, ok bool) {
	switch v.kind {
	case unset, null:
		return "", 0, false, true
	case boolean, integer:
		return strconv.FormatInt(v.n, 10), v.n, true, true
	case text:
		if n, err := strconv.ParseInt(v.s, 10, 64); err == nil && strconv.FormatInt(n, 10) == v.s {
			return v.s, n, true, true
		}
		return v.s, 0, false, true
	}
	return "", 0, false, false
}

func (t *table) clone() *table {
	c := *t
	c.items = maps.Clone(t.items)
	if c.items == nil {
		c.items = map[string]Value{}
	}
	return &c
}

// put stores item, at the next free index when key is nil. It reports false
// when the position is not known, which leaves the whole array unknown.
func (t *table) put(key *Value, item Value) bool {
	if item.kind == unset {
		item.kind = null
	}
	if key == nil {
		if t.noNext || t.open || t.next < 0 {
			return false
		}
		t.items[strconv.FormatInt(t.next, 10)] = item
		t.next++
		return true
	}
	name, index, isIndex, ok := arrayKey(*key)
	if !ok {
		return false
	}
	t.items[name] = item
	switch {
	case isIndex && index < 0:
		// PHP 8.3 changed the index that follows a negative one.
		t.noNext = true
	case isIndex && index >= t.next:
		t.next = index + 1
	}
	return true
}

// equalLoose is PHP's ==. settled is false when the answer is not known.
func equalLoose(a, b Value) (equal, settled bool) {
	if a.kind == boolean || b.kind == boolean || a.kind <= null || b.kind <= null {
		x, errA := a.Bool()
		y, errB := b.Bool()
		if errA != nil || errB != nil {
			return false, false
		}
		// null == "0" is false, although both are falsy.
		if a.kind != boolean && b.kind != boolean && (a.kind == text || b.kind == text) {
			return a.s == b.s, true
		}
		return x == y, true
	}
	switch {
	case a.kind == integer && b.kind == integer:
		return a.n == b.n, true
	case a.kind == text && b.kind == text:
		if a.s == b.s {
			return true, true
		}
		return false, !looksNumeric(a.s) || !looksNumeric(b.s)
	}
	return false, false
}

// equalStrict is PHP's ===.
func equalStrict(a, b Value) (equal, settled bool) {
	known := func(v Value) bool { return v.kind != unknown && v.kind != location && v.kind != array }
	if !known(a) || !known(b) {
		return false, false
	}
	if a.kind == unset {
		a.kind = null
	}
	if b.kind == unset {
		b.kind = null
	}
	return a == b, true
}

// looksNumeric errs towards true: numeric strings compare as numbers.
func looksNumeric(s string) bool {
	return s != "" && strings.ContainsRune("0123456789+-. \t\n\r\v\f", rune(s[0]))
}
