package firewall

import (
	"errors"
	"fmt"
)

var (
	// ErrStateCommitUncertain means the transaction body succeeded but storage
	// did not acknowledge commit. The new revision may be visible; callers must
	// reconcile before retrying and must not infer rollback or durable success.
	ErrStateCommitUncertain = errors.New("firewall state commit outcome uncertain")
	// ErrStateUninitialized means no complete snapshot has been committed.
	ErrStateUninitialized = errors.New("firewall state is uninitialized")
	// ErrStateConflict requires re-reading state before constructing another change.
	ErrStateConflict = errors.New("firewall state revision conflict")
	// ErrStateCorrupt means stored state cannot safely be used or overwritten.
	ErrStateCorrupt = errors.New("firewall state is corrupt or unsupported")
	// ErrStateUnsupported means a newer build wrote the stored value. It is
	// refused like corruption: this build can neither read nor overwrite it.
	ErrStateUnsupported = fmt.Errorf("%w: written by a newer build", ErrStateCorrupt)
	// ErrStateHeld means another process, usually the daemon, has it open.
	ErrStateHeld = errors.New("firewall state is held by another process")
)

// StateCommitError carries the result of checking an uncertain replacement
// while the store still excludes other writers. Only a visible replacement
// has a nonzero revision and detached previous rows. Visibility says nothing
// about durability.
type StateCommitError struct {
	Cause           error
	VisibleRevision uint64
	Previous        FirewallState
}

func (e *StateCommitError) Error() string { return e.Cause.Error() }
func (e *StateCommitError) Unwrap() error { return e.Cause }

// StateStore is the firewall-owned, lossless persistence contract for the saved
// rows and the firewall clock. No method filters, normalizes, merges,
// infers provenance, renews expiry, or touches the kernel.
//
// Read returns detached state and its revision, or only an error. Replace
// atomically replaces all four collections if the expected revision matches.
// Revision zero initializes a previously uninitialized snapshot. A successful
// replacement returns the new revision; an error returns zero. Callers must not
// mutate input slices during a call. Times retain their persisted instant and
// offset, not process-local monotonic clock or location metadata.
//
// Action admission must later share the private store transaction that replaces
// state; callers must not compose this operation with separate action writes.
type StateStore interface {
	ReadFirewallState() (FirewallState, uint64, error)
	ReplaceFirewallState(expectedRevision uint64, state FirewallState) (uint64, error)
	// FirewallRevision is the revision ReadFirewallState would return.
	FirewallRevision() (uint64, error)
	// ReadLeaseCheckpoint returns the saved firewall clock, nil if there is none.
	ReadLeaseCheckpoint() (*LeaseCheckpoint, error)
	// SaveLeaseCheckpoint replaces the saved clock. The rows keep their revision.
	SaveLeaseCheckpoint(LeaseCheckpoint) error
}

// UnreadableStore answers everything with err. An engine built on it still
// installs base rules on a host without any, and refuses the rest.
func UnreadableStore(err error) StateStore { return unreadableStore{err} }

type unreadableStore struct{ err error }

func (s unreadableStore) ReadFirewallState() (FirewallState, uint64, error) {
	return FirewallState{}, 0, s.err
}
func (s unreadableStore) ReplaceFirewallState(uint64, FirewallState) (uint64, error) {
	return 0, s.err
}
func (s unreadableStore) FirewallRevision() (uint64, error)              { return 0, s.err }
func (s unreadableStore) ReadLeaseCheckpoint() (*LeaseCheckpoint, error) { return nil, s.err }
func (s unreadableStore) SaveLeaseCheckpoint(LeaseCheckpoint) error      { return s.err }
