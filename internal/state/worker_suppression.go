package state

import "github.com/pidginhost/csm/internal/alert"

// SuppressedAt lets a transient worker consult the current rules without
// opening the daemon's state or refreshing any of its backups.
func SuppressedAt(path string, f alert.Finding) (bool, error) {
	st := &Store{path: path}
	rules, err := st.LoadSuppressionsChecked()
	if err != nil {
		return false, err
	}
	return st.IsSuppressed(f, rules), nil
}

// Directory is the state directory opened by the daemon. A reloaded
// configuration may already name another one.
func (s *Store) Directory() string { return s.path }
