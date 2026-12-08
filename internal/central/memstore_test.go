package central

import (
	"bytes"
	"errors"
	"sync"
)

var errPutFailed = errors.New("memstore: put failed")

// memStore is an in-memory Store. failPuts makes every put fail.
type memStore struct {
	mu       sync.Mutex
	vals     map[string][]byte
	failPuts bool
}

func newMemStore() *memStore { return &memStore{vals: map[string][]byte{}} }

func (m *memStore) CentralState(key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.vals[key]), nil
}

func (m *memStore) UpdateCentralState(updates map[string][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPuts {
		return errPutFailed
	}
	for key, val := range updates {
		if val == nil {
			delete(m.vals, key)
		} else {
			m.vals[key] = bytes.Clone(val)
		}
	}
	return nil
}

func (m *memStore) setFailPuts(fail bool) {
	m.mu.Lock()
	m.failPuts = fail
	m.mu.Unlock()
}

func (m *memStore) get(key string) []byte {
	v, _ := m.CentralState(key)
	return v
}
