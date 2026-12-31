//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
)

// Engine tests seed and inspect state.json directly. Their engines get this
// store over it; production engines get the database.
func init() { defaultStateStore = NewStateFileStore }

// writeFirewallStateJSON lets tests fail or observe a save.
var writeFirewallStateJSON = atomicio.AtomicWriteJSON

// stateFileKey notices every write, a test's own included.
type stateFileKey struct {
	mod, change time.Time
	size        int64
	ino         uint64
}

// Revisions outlive a store, as in a database: engines of one test share
// the directory. A test's write hook may read what a crash would leave, so
// only writers wait for a write.
var stateFileRevisions = struct {
	sync.Mutex
	writers sync.Mutex
	dirs    map[string]*stateFileRevision
}{dirs: map[string]*stateFileRevision{}}

type stateFileRevision struct {
	key      stateFileKey
	revision uint64
}

type stateFileStore struct{ dir string }

func NewStateFileStore(dir string) StateStore { return stateFileStore{dir} }

func newFileStoreEngine(cfg *FirewallConfig, statePath string) (*Engine, error) {
	return NewEngine(cfg, statePath, NewStateFileStore(filepath.Join(statePath, "firewall")))
}

func rowsIn(s FirewallState) JournalRows {
	return JournalRows{Blocked: s.Blocked, BlockedNet: s.BlockedNet, Allowed: s.Allowed, PortAllowed: s.PortAllowed}
}

func (s stateFileStore) path() string { return filepath.Join(s.dir, "state.json") }

// revisionLocked counts a file nobody has seen yet as one more revision.
func (s stateFileStore) revisionLocked() (*stateFileRevision, error) {
	info, err := os.Stat(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrStateUninitialized
	}
	if err != nil {
		return nil, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	key := stateFileKey{info.ModTime(), time.Unix(stat.Ctim.Unix()), info.Size(), stat.Ino}
	saved := stateFileRevisions.dirs[s.dir]
	if saved == nil {
		saved = &stateFileRevision{}
		stateFileRevisions.dirs[s.dir] = saved
	}
	if saved.key != key {
		saved.key = key
		saved.revision++
	}
	return saved, nil
}

func (s stateFileStore) FirewallRevision() (uint64, error) {
	stateFileRevisions.Lock()
	defer stateFileRevisions.Unlock()
	saved, err := s.revisionLocked()
	if err != nil {
		return 0, err
	}
	return saved.revision, nil
}

func (s stateFileStore) ReadFirewallState() (FirewallState, uint64, error) {
	stateFileRevisions.Lock()
	defer stateFileRevisions.Unlock()
	saved, err := s.revisionLocked()
	if err != nil {
		return FirewallState{}, 0, err
	}
	data, err := os.ReadFile(s.path())
	if err != nil {
		return FirewallState{}, 0, err
	}
	var state FirewallState
	if err = json.Unmarshal(data, &state); err != nil {
		return FirewallState{}, 0, fmt.Errorf("%w: %w", ErrStateCorrupt, err)
	}
	return state, saved.revision, nil
}

func (s stateFileStore) ReplaceFirewallState(expected uint64, state FirewallState) (uint64, error) {
	stateFileRevisions.writers.Lock()
	defer stateFileRevisions.writers.Unlock()
	_, revision, err := s.ReadFirewallState()
	if err != nil && !errors.Is(err, ErrStateUninitialized) {
		return 0, err
	}
	if revision != expected {
		return 0, ErrStateConflict
	}
	data, err := json.MarshalIndent(&state, "", "  ")
	if err != nil {
		return 0, err
	}
	var back FirewallState
	if err = json.Unmarshal(data, &back); err != nil {
		return 0, err
	}
	if again, _ := json.MarshalIndent(&back, "", "  "); !bytes.Equal(again, data) || !sameTexts(reflect.ValueOf(state), reflect.ValueOf(back)) {
		return 0, errors.New("a row does not survive saving")
	}
	if err = writeFirewallStateJSON(s.path(), 0o600, &state); err != nil {
		// As after a rename whose sync failed: the change is visible.
		if got, readErr := os.ReadFile(s.path()); readErr == nil && bytes.Equal(got, data) {
			return 0, fmt.Errorf("%w: %w", ErrStateCommitUncertain, err)
		}
		return 0, err
	}
	revision, err = s.FirewallRevision()
	if errors.Is(err, ErrStateUninitialized) {
		// A test that only observes the save wrote nothing.
		return expected + 1, nil
	}
	return revision, err
}

// sameTexts compares what JSON can change without an error: text and times.
func sameTexts(a, b reflect.Value) bool {
	if a.Type() == reflect.TypeFor[time.Time]() {
		left, right := a.Interface().(time.Time), b.Interface().(time.Time)
		_, leftOffset := left.Zone()
		_, rightOffset := right.Zone()
		return leftOffset == rightOffset && left.Equal(right)
	}
	switch a.Kind() {
	case reflect.String:
		return a.String() == b.String()
	case reflect.Struct:
		for i := range a.NumField() {
			if a.Type().Field(i).IsExported() && !sameTexts(a.Field(i), b.Field(i)) {
				return false
			}
		}
	case reflect.Slice:
		for i := range a.Len() {
			if !sameTexts(a.Index(i), b.Index(i)) {
				return false
			}
		}
	}
	return true
}

func (s stateFileStore) ReadLeaseCheckpoint() (*LeaseCheckpoint, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, leaseCheckpointFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ck LeaseCheckpoint
	if err = json.Unmarshal(data, &ck); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStateCorrupt, err)
	}
	return &ck, nil
}

func (s stateFileStore) SaveLeaseCheckpoint(ck LeaseCheckpoint) error {
	return atomicio.AtomicWriteJSON(filepath.Join(s.dir, leaseCheckpointFile), 0o600, ck)
}
