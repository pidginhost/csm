package central

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/store"
)

var errPutFailed = errors.New("memstore: put failed")

// memStore is an in-memory Store. failPuts makes every put fail; updates
// records every update applied.
type memStore struct {
	mu       sync.Mutex
	vals     map[string][]byte
	entries  map[string][]byte
	updates  []store.CentralUpdate
	failPuts bool
}

func newMemStore() *memStore {
	return &memStore{vals: map[string][]byte{}, entries: map[string][]byte{}}
}

func (m *memStore) LoadCentralState() (store.CentralSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clone := func(src map[string][]byte) map[string][]byte {
		out := make(map[string][]byte, len(src))
		for k, v := range src {
			out[k] = bytes.Clone(v)
		}
		return out
	}
	return store.CentralSnapshot{Keys: clone(m.vals), Entries: clone(m.entries)}, nil
}

func (m *memStore) UpdateCentralState(u store.CentralUpdate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPuts {
		return errPutFailed
	}
	for key, val := range u.Keys {
		if val == nil {
			delete(m.vals, key)
		} else {
			m.vals[key] = bytes.Clone(val)
		}
	}
	if u.ReplaceEntries {
		clear(m.entries)
	}
	for _, k := range u.DelEntries {
		delete(m.entries, k)
	}
	for k, v := range u.PutEntries {
		m.entries[k] = bytes.Clone(v)
	}
	m.updates = append(m.updates, u)
	return nil
}

func (m *memStore) setFailPuts(fail bool) {
	m.mu.Lock()
	m.failPuts = fail
	m.mu.Unlock()
}

func (m *memStore) get(key string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.vals[key])
}

// lastUpdate is the last update applied.
func (m *memStore) lastUpdate(t *testing.T) store.CentralUpdate {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.updates) == 0 {
		t.Fatal("no update applied")
	}
	return m.updates[len(m.updates)-1]
}

func (m *memStore) entryKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.entries))
}

// holdList stores l the way the client saves it.
func (m *memStore) holdList(t *testing.T, l *centralproto.List) {
	t.Helper()
	meta, err := l.StoredMeta()
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vals[keyList] = meta
	clear(m.entries)
	for k, e := range l.Entries {
		if m.entries[centralproto.StoredEntryKey(k)], err = centralproto.StoredEntry(e); err != nil {
			t.Fatal(err)
		}
	}
}
