// Package catalog lists every kernel mitigation entry CSM ships, in a fixed
// order. Entries with an Owner are started by that owner; the daemon's
// generic loop starts the rest.
package catalog

import (
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgzerocopy"
)

// All returns the catalog in its fixed order.
func All() []kmitigation.Entry {
	return []kmitigation.Entry{
		afalgblock.Entry,
		afalgzerocopy.Entry,
	}
}

// Lookup returns the entry with the given ID. It also knows the
// unexplained-root entry, which the daemon starts outside All().
func Lookup(id string) (kmitigation.Entry, bool) {
	for _, e := range append(All(), kmitigation.UnexplainedRoot) {
		if e.ID == id {
			return e, true
		}
	}
	return kmitigation.Entry{}, false
}
