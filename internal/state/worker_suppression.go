package state

import (
	"encoding/json"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

// SuppressedAt lets a transient worker consult the current rules without
// opening the daemon's state or refreshing any of its backups.
func SuppressedAt(path string, f alert.Finding) (bool, error) {
	matches, err := SuppressionMatcherAt(path)
	if err != nil {
		return false, err
	}
	return matches(f), nil
}

// SuppressionMatcherAt reads one snapshot for a batch without opening the
// daemon's store. A later file action needs a fresh snapshot after admission.
func SuppressionMatcherAt(path string) (func(alert.Finding) bool, error) {
	st := &Store{path: path}
	rules, err := st.LoadSuppressionsChecked()
	if err != nil {
		return nil, err
	}
	return func(f alert.Finding) bool { return st.IsSuppressed(f, rules) }, nil
}

// Directory is the state directory opened by the daemon. A reloaded
// configuration may already name another one.
func (s *Store) Directory() string { return s.path }

// ReadRawAt reads a reservation the daemon just saved. Opening a second
// store would refresh backups and might return an older reservation.
func ReadRawAt(path, key string) (string, error) {
	dir, err := safepath.OpenDir(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.OpenFile("state.json", os.O_RDONLY|unix.O_NOCTTY, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("state is not a regular file")
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return "", err
	}
	var entries map[string]struct{ Hash string }
	if err := json.Unmarshal(data, &entries); err != nil {
		return "", err
	}
	entry, ok := entries[key]
	if !ok {
		return "", errors.New("missing state entry")
	}
	return entry.Hash, nil
}
