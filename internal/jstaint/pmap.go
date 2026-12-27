package jstaint

import "math/bits"

// pmap is an immutable map from small integers to V, a big-endian Patricia
// tree. An update copies one path and shares the rest, so a copy is free and
// two maps with a common history are compared and merged at the cost of their
// differences. A file with thousands of objects forks its state at every
// branch and call, and each fork changes only a few of them.
type pmap[V comparable] struct{ root *pnode[V] }

// pnode is a leaf when bit is zero. Otherwise key is the prefix above bit that
// every key below shares, left has that bit clear and right has it set.
type pnode[V comparable] struct {
	key, bit    uint32
	left, right *pnode[V]
	val         V
}

func (n *pnode[V]) covers(key uint32) bool { return keyPrefix(key, n.bit) == n.key }

func keyPrefix(key, bit uint32) uint32 {
	if bit == 0 {
		return key
	}
	return key &^ (bit<<1 - 1)
}

func (m pmap[V]) get(key uint32) (V, bool) {
	n := m.root
	for n != nil && n.bit != 0 {
		if key&n.bit == 0 {
			n = n.left
		} else {
			n = n.right
		}
	}
	if n == nil || n.key != key {
		var zero V
		return zero, false
	}
	return n.val, true
}

func (m pmap[V]) set(key uint32, val V) pmap[V] {
	return pmap[V]{setNode(m.root, &pnode[V]{key: key, val: val})}
}

func setNode[V comparable](n, leaf *pnode[V]) *pnode[V] {
	switch {
	case n == nil || n.bit == 0 && n.key == leaf.key:
		return leaf
	case n.bit == 0 || !n.covers(leaf.key):
		return joinNodes(n, leaf)
	case leaf.key&n.bit == 0:
		return branchNode(n.key, n.bit, setNode(n.left, leaf), n.right)
	default:
		return branchNode(n.key, n.bit, n.left, setNode(n.right, leaf))
	}
}

func (m pmap[V]) del(key uint32) pmap[V] { return pmap[V]{delNode(m.root, key)} }

func delNode[V comparable](n *pnode[V], key uint32) *pnode[V] {
	switch {
	case n == nil || !n.covers(key):
		return n
	case n.bit == 0:
		return nil
	case key&n.bit == 0:
		return branchNode(n.key, n.bit, delNode(n.left, key), n.right)
	default:
		return branchNode(n.key, n.bit, n.left, delNode(n.right, key))
	}
}

func branchNode[V comparable](prefix, bit uint32, left, right *pnode[V]) *pnode[V] {
	if left == nil {
		return right
	}
	if right == nil {
		return left
	}
	return &pnode[V]{key: prefix, bit: bit, left: left, right: right}
}

// joinNodes combines two trees whose prefixes differ.
func joinNodes[V comparable](a, b *pnode[V]) *pnode[V] {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	bit := uint32(1) << (bits.Len32(a.key^b.key) - 1)
	if a.key&bit != 0 {
		a, b = b, a
	}
	return branchNode(keyPrefix(a.key, bit), bit, a, b)
}

// each visits the entries in key order.
func (m pmap[V]) each(visit func(uint32, V)) { eachNode(m.root, visit) }

func eachNode[V comparable](n *pnode[V], visit func(uint32, V)) {
	for ; n != nil; n = n.right {
		if n.bit == 0 {
			visit(n.key, n.val)
			return
		}
		eachNode(n.left, visit)
	}
}

// pmerge joins two maps. Entries the maps share keep their value unseen. onlyA
// and onlyB may drop or replace an entry that one side lacks; nil keeps it.
type pmerge[V comparable] struct {
	both         func(key uint32, a, b V) (V, bool)
	onlyA, onlyB func(key uint32, v V) (V, bool)
	work         *int
}

func (p *pmerge[V]) merge(a, b pmap[V]) pmap[V] { return pmap[V]{p.nodes(a.root, b.root)} }

func (p *pmerge[V]) nodes(a, b *pnode[V]) *pnode[V] {
	if a == b {
		return a
	}
	*p.work++
	switch {
	case a == nil:
		return p.only(b, p.onlyB)
	case b == nil:
		return p.only(a, p.onlyA)
	case a.bit == b.bit && a.key == b.key:
		if a.bit == 0 {
			v, keep := p.both(a.key, a.val, b.val)
			switch {
			case !keep:
				return nil
			case v == a.val:
				return a
			case v == b.val:
				return b
			}
			return &pnode[V]{key: a.key, val: v}
		}
		left, right := p.nodes(a.left, b.left), p.nodes(a.right, b.right)
		switch {
		case left == a.left && right == a.right:
			return a
		case left == b.left && right == b.right:
			return b
		}
		return branchNode(a.key, a.bit, left, right)
	case a.bit > b.bit && a.covers(b.key):
		if b.key&a.bit == 0 {
			return branchNode(a.key, a.bit, p.nodes(a.left, b), p.only(a.right, p.onlyA))
		}
		return branchNode(a.key, a.bit, p.only(a.left, p.onlyA), p.nodes(a.right, b))
	case b.bit > a.bit && b.covers(a.key):
		if a.key&b.bit == 0 {
			return branchNode(b.key, b.bit, p.nodes(a, b.left), p.only(b.right, p.onlyB))
		}
		return branchNode(b.key, b.bit, p.only(b.left, p.onlyB), p.nodes(a, b.right))
	default:
		return joinNodes(p.only(a, p.onlyA), p.only(b, p.onlyB))
	}
}

func (p *pmerge[V]) only(n *pnode[V], keep func(uint32, V) (V, bool)) *pnode[V] {
	if n == nil || keep == nil {
		return n
	}
	*p.work++
	if n.bit == 0 {
		v, kept := keep(n.key, n.val)
		switch {
		case !kept:
			return nil
		case v == n.val:
			return n
		}
		return &pnode[V]{key: n.key, val: v}
	}
	left, right := p.only(n.left, keep), p.only(n.right, keep)
	if left == n.left && right == n.right {
		return n
	}
	return branchNode(n.key, n.bit, left, right)
}

// pmapEqual compares two maps. The tree of a key set has one shape, so equal
// maps have equal trees.
func pmapEqual[V comparable](a, b pmap[V], equal func(a, b V) bool, work *int) bool {
	return nodesEqual(a.root, b.root, equal, work)
}

func nodesEqual[V comparable](a, b *pnode[V], equal func(a, b V) bool, work *int) bool {
	if a == b {
		return true
	}
	*work++
	if a == nil || b == nil || a.key != b.key || a.bit != b.bit {
		return false
	}
	if a.bit == 0 {
		return equal(a.val, b.val)
	}
	return nodesEqual(a.left, b.left, equal, work) && nodesEqual(a.right, b.right, equal, work)
}
