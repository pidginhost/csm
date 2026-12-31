//go:build linux

package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// defaultStateStore serves an engine built without NewEngine. Only tests
// build one; NewEngine refuses to go without a store.
var defaultStateStore = func(string) StateStore { return noStateStore{} }

// noStateStore holds nothing and saves nothing.
type noStateStore struct{}

var errNoStateStore = errors.New("the firewall engine has no state store")

func (noStateStore) ReadFirewallState() (FirewallState, uint64, error) {
	return FirewallState{}, 0, ErrStateUninitialized
}
func (noStateStore) ReplaceFirewallState(uint64, FirewallState) (uint64, error) {
	return 0, errNoStateStore
}
func (noStateStore) FirewallRevision() (uint64, error)              { return 0, ErrStateUninitialized }
func (noStateStore) ReadLeaseCheckpoint() (*LeaseCheckpoint, error) { return nil, nil }
func (noStateStore) SaveLeaseCheckpoint(LeaseCheckpoint) error      { return errNoStateStore }

func (e *Engine) stateStore() StateStore {
	if e.state == nil {
		return defaultStateStore(e.statePath)
	}
	return e.state
}

// stateCacheKey says which saved rows the cache mirrors. Its zero value
// matches none, so the next read asks the store.
type stateCacheKey struct {
	revision  uint64
	savedRows int // before address deduplication and expiry
}

// Keep the outcome with a detached snapshot. Another lookup, including a
// journal read, can succeed before a change based on a failed read is saved.
type stateOrigin struct {
	revision uint64
	failed   bool
}

// savedRowsLocked reads the rows as saved. Revision zero means none were
// saved yet.
func (e *Engine) savedRowsLocked() (FirewallState, uint64, error) {
	state, revision, err := e.stateStore().ReadFirewallState()
	if errors.Is(err, ErrStateUninitialized) {
		state, revision, err = FirewallState{}, 0, nil
	}
	e.stateReadErr = err
	if err != nil {
		return FirewallState{}, 0, err
	}
	if revision != e.stateRevision {
		e.stateRevision, e.foreignRevision = revision, revision
		e.expiredRows = FirewallState{} // cleanup belongs to the replaced rows
	}
	state.origin = &stateOrigin{revision: revision}
	return state, revision, nil
}

// cacheCurrentLocked reports whether the cache mirrors the saved rows.
func (e *Engine) cacheCurrentLocked() bool {
	if e.stateCache == nil || e.stateCacheKey.revision == 0 {
		return false
	}
	revision, err := e.stateStore().FirewallRevision()
	return err == nil && revision == e.stateCacheKey.revision
}

// Held rows can answer lookups during a read failure. They cannot replace
// the running ruleset or serve as the basis for a change.
func (e *Engine) stateFaultLocked() error {
	if e.stateReadErr == nil {
		return nil
	}
	return fmt.Errorf("firewall state unreadable: %w", e.stateReadErr)
}

// A newer successful lookup clears the read error but cannot make the
// failed snapshot writable. The caller must rebuild the change.
func (e *Engine) snapshotFaultLocked(s FirewallState) error {
	if s.origin == nil || !s.origin.failed {
		return nil
	}
	if err := e.stateFaultLocked(); err != nil {
		return err
	}
	return ErrStateConflict
}

// loadStateFile returns a deep copy of the cached firewall state with
// expired entries pruned. The store is read again only when its revision
// differs from the cached one (or the cache is empty).
//
// All callers must hold e.mu. The returned value is safe to mutate
// without affecting the cache; mutators write back via saveState which
// rebuilds the cache from the passed-in struct.
//
// Hot read paths (IsBlocked, IsSubnetBlocked, IsAllowed) bypass this
// allocation by consulting the index maps directly.
func (e *Engine) loadStateFile() FirewallState {
	return e.loadStateFileAtLocked(e.expiryNow())
}

func (e *Engine) loadStateFileAtLocked(now time.Time) FirewallState {
	e.ensureStateCacheAtLocked(now)
	var state FirewallState
	if e.stateCache != nil {
		state = copyFirewallState(*e.stateCache)
	}
	if e.stateReadErr != nil {
		state.origin = &stateOrigin{failed: true}
	}
	return state
}

// loadStateFileRawLocked reads the saved rows without pruning expired
// entries. Expiry cleanup needs the stale rows so it can remove matching
// nftables elements before writing the active state back.
func (e *Engine) loadStateFileRawLocked() (FirewallState, bool) {
	state, _, err := e.savedRowsLocked()
	return state, err == nil
}

// ensureStateCacheLocked populates or refreshes e.stateCache. A hit costs
// one revision check.
//
// Expired entries are pruned in-place after load so IsBlocked and the
// other index-backed lookups never report a stale block. Pruning
// updates the index maps via rebuildIndexLocked.
func (e *Engine) ensureStateCacheLocked() {
	e.ensureStateCacheAtLocked(e.expiryNow())
}

func (e *Engine) ensureStateCacheAtLocked(now time.Time) {
	if e.cacheCurrentLocked() {
		e.stateReadErr = nil
		e.applyExpiryAtLocked(now)
		return
	}
	fresh, revision, err := e.savedRowsLocked()
	if err != nil {
		if e.stateCache != nil {
			e.applyExpiryAtLocked(now)
		}
		return
	}
	e.stateCacheKey = stateCacheKey{revision: revision, savedRows: fresh.rowCount()}
	e.overlayUnverifiedBlockActionsLocked(&fresh)
	normalizeFirewallStateIPs(&fresh)
	e.stateCache = &fresh
	e.applyExpiryAtLocked(now)
	e.rebuildIndexLocked()
}

// saveState writes the rows and rebuilds the in-memory cache to reflect the
// just-written snapshot. Callers must hold e.mu.
//
// The cache rebuild deep-copies the input slices so a caller that
// keeps mutating the local FirewallState after saveState returns cannot
// corrupt the cache.
func (e *Engine) saveState(s *FirewallState) error {
	if s.origin == nil && e.stateCache == nil {
		if _, _, err := e.savedRowsLocked(); err != nil {
			return e.stateFaultLocked()
		}
	}
	return e.writeStateLocked(e.prepareStateLocked(*s))
}

// writeStateLocked persists a prepared state without merging rows. Callers
// must first load the prior state and preserve any pending action marks.
func (e *Engine) writeStateLocked(state FirewallState) error {
	// Someone else, such as a rollback, replaced the rows this change was
	// built from. Rows built without a load carry no origin.
	if err := e.snapshotFaultLocked(state); err != nil {
		return err
	}
	if from := state.origin; from != nil && from.revision < e.foreignRevision {
		return ErrStateConflict
	}
	revision, err := e.stateStore().ReplaceFirewallState(e.stateRevision, state)
	if errors.Is(err, ErrStateCommitUncertain) && e.savedMatchesLocked(&state, err) {
		e.setStateCacheLocked(&state)
		return &stateDurabilityError{cause: err}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "firewall: saving the firewall state failed: %v\n", err)
		return err
	}
	e.stateRevision = revision
	e.setStateCacheLocked(&state)
	e.unverifiedBlockActions = nil
	e.failedBlockActions = nil
	e.blockBatchStateErr = nil
	e.blockRemovalPending = false
	return nil
}

// savedMatchesLocked reports whether an unconfirmed commit is visible. The
// revision it made is then the engine's own. A later rollback can have
// identical rows and must not be overwritten by the compensating write.
func (e *Engine) savedMatchesLocked(state *FirewallState, cause error) bool {
	if commit, ok := errors.AsType[*StateCommitError](cause); ok {
		if commit.VisibleRevision == 0 || commit.VisibleRevision != e.stateRevision+1 {
			return false
		}
		e.stateRevision = commit.VisibleRevision
		return true
	}
	got, revision, err := e.stateStore().ReadFirewallState()
	if err != nil || revision != e.stateRevision+1 {
		return false
	}
	want, wantErr := json.Marshal(state)
	have, haveErr := json.Marshal(&got)
	if wantErr != nil || haveErr != nil || !bytes.Equal(want, have) {
		return false
	}
	e.stateRevision = revision
	return true
}

func (e *Engine) setStateCacheLocked(s *FirewallState) {
	state := copyFirewallState(*s)
	state.origin = &stateOrigin{revision: e.stateRevision}
	e.stateCacheKey = stateCacheKey{revision: e.stateRevision, savedRows: s.rowCount()}
	e.overlayUnverifiedBlockActionsLocked(&state)
	normalizeFirewallStateIPs(&state)
	e.stateCache = &state
	e.rebuildIndexLocked()
}

func (e *Engine) clearStateCacheLocked() {
	e.stateCache = nil
	e.stateCacheKey = stateCacheKey{}
	e.rebuildIndexLocked()
}
