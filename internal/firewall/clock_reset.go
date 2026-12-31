package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/safepath"
)

// leaseCheckpointFile, beside the state file, keeps the lease clock across
// restarts. Older builds ignore it.
const leaseCheckpointFile = "lease.json"

// LeaseCheckpoint is the lease clock as last saved, with the boot it was
// read in and the time since that boot. Within one boot a restart resumes
// at the checkpoint plus the time elapsed since it, whatever the wall clock
// did meanwhile; a new boot proves no downtime and resumes at the
// checkpoint itself. Clock sampling latency can only shorten
// restoration.
type LeaseCheckpoint struct {
	Lease     time.Time     `json:"lease"`
	BootID    string        `json:"boot_id"`
	SinceBoot time.Duration `json:"since_boot"`
}

// Valid reports whether the engine can resume the clock from this checkpoint.
func (ck LeaseCheckpoint) Valid() bool {
	return !ck.Lease.IsZero() && ck.BootID != "" && ck.SinceBoot >= 0
}

// clockResetFile, beside the state file, marks an operator's clock reset
// that is not finished: the ledger commits its part first, so a crash after
// it leaves the rows here still to move.
const clockResetFile = "clock_reset.json"

// An apply-confirmed rollback can still put these rows back after a reset.
const rollbackStateFile = "rollback.nft.state.json"

// clockReset is what moving the rows once needs: how far back, the ledger
// mark before the move, and the rows and lease checkpoint as they were. The
// digests name the files, for a version without the database. Revision is that
// of the rows in the database; an older version leaves it out.
type clockReset struct {
	Back     time.Duration    `json:"back"`
	Mark     time.Time        `json:"mark"`
	State    string           `json:"state_sha256,omitempty"`
	Rollback string           `json:"rollback_sha256,omitempty"`
	Lease    *LeaseCheckpoint `json:"lease,omitempty"`
	Revision uint64           `json:"revision,omitempty"`
	// A later ledger tick can reach the old mark while the copies lag.
	Moved bool `json:"moved,omitempty"`
	// A marker left by an older version names the clock in its file. The
	// database can be ahead of that file. Keep both names across a crash.
	SavedLease *LeaseCheckpoint `json:"saved_lease,omitempty"`
}

// ClockResetStore moves timed rows and their lease checkpoint together.
// A nil checkpoint leaves the clock alone.
type ClockResetStore interface {
	StateStore
	CopyError() error
	ResetFirewallClock(revision uint64, rows FirewallState, lease *LeaseCheckpoint) error
}

// PrepareClockReset records that the ledger's clock is about to move back
// from mark by back. Nothing changes yet. Rows that cannot be read refuse it,
// and so do copies that are behind the database: an older version would finish
// the reset on them. Without a state only the files are reset.
func PrepareClockReset(statePath string, state ClockResetStore, back time.Duration, mark time.Time) error {
	dir := filepath.Join(statePath, "firewall")
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	r := clockReset{Back: back, Mark: mark}
	var err error
	if _, r.State, err = readClockResetState(dir, "state.json"); err != nil {
		return err
	}
	if _, r.Rollback, err = readClockResetState(dir, rollbackStateFile); err != nil {
		return err
	}
	if state == nil {
		r.Lease, _, err = readClockResetLease(dir)
	} else {
		var current bool
		if current, err = copiesCurrent(dir, state, false); err == nil && !current {
			err = errors.New("the copies of the firewall state for older versions are behind; check the disk space")
		}
		if err == nil {
			r.Revision, err = state.FirewallRevision()
		}
		if err == nil {
			r.Lease, err = state.ReadLeaseCheckpoint()
		}
	}
	if err != nil {
		return err
	}
	return r.save(dir)
}

func (r clockReset) save(dir string) error {
	return atomicio.AtomicWriteJSON(filepath.Join(dir, clockResetFile), 0o600, r)
}

// ClockResetPending reports a prepared reset that was not finished.
func ClockResetPending(statePath string) (bool, error) {
	info, err := os.Lstat(filepath.Join(statePath, "firewall", clockResetFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil && !info.Mode().IsRegular() {
		return false, errors.New("the unfinished clock reset is not a regular file")
	}
	return err == nil, err
}

// FinishClockReset completes or drops a prepared reset once the ledger's
// saved time is mark. A ledger that moved takes the rows with it: those of an
// admission action, which must keep the ledger's expiry, and those written on
// the wrong clock. Rows and clock move once each, whatever interrupted the
// last try. A nil state means there is no usable database, only files. The
// caller holds the state lock; no engine has read the rows yet.
//
// The marker stays while a copy is behind the database: an older version
// started before the next try must still find what to move.
func FinishClockReset(statePath string, state ClockResetStore, mark time.Time) error {
	return finishClockReset(statePath, state, nil, mark)
}

// FinishClockResetFromCopies also preserves a clock that is still readable
// in a database whose rows cannot be used.
func FinishClockResetFromCopies(statePath string, saved *LeaseCheckpoint, mark time.Time) error {
	return finishClockReset(statePath, nil, saved, mark)
}

func finishClockReset(statePath string, state ClockResetStore, saved *LeaseCheckpoint, mark time.Time) error {
	dir := filepath.Join(statePath, "firewall")
	data, err := readClockResetFile(dir, clockResetFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if mark.IsZero() {
		return errors.New("cannot finish the pending clock reset without the saved admission clock")
	}
	var r clockReset
	if err = json.Unmarshal(data, &r); err != nil || r.Back <= 0 || r.Mark.IsZero() {
		return fmt.Errorf("the unfinished clock reset is damaged: %w", errors.Join(err, errors.New("invalid marker")))
	}
	if r.Moved || mark.Before(r.Mark) {
		if err = r.moveFile(dir, rollbackStateFile, r.Rollback); err != nil {
			return err
		}
		if state == nil {
			err = errors.Join(r.moveFile(dir, "state.json", r.State), r.moveLeaseFile(dir, saved))
		} else {
			var current bool
			if current, err = r.moveSaved(dir, state); err == nil && !current {
				if r.Moved {
					return nil
				}
				r.Moved = true
				return r.save(dir)
			}
		}
		if err != nil {
			return err
		}
	}
	// A previous attempt can have published a file but failed its directory
	// sync. Make those names durable before forgetting how to repair them.
	root, err := openClockResetDir(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err = root.Sync(); err != nil {
		return err
	}
	if err = root.Remove(clockResetFile); err != nil {
		return err
	}
	return root.Sync()
}

// moveSaved moves the rows and the clock where settling will read them: each
// in its file if an older version wrote that, else in the database. There the
// revision tells whether the rows moved already, the checkpoint does for the
// clock.
func (r *clockReset) moveSaved(dir string, state ClockResetStore) (current bool, err error) {
	rowsNewer, err := changedByOther(dir, "state.json")
	if err != nil {
		return false, err
	}
	leaseNewer, err := changedByOther(dir, leaseCheckpointFile)
	if err != nil {
		return false, err
	}
	saved, err := state.ReadLeaseCheckpoint()
	if err != nil {
		return false, err
	}
	rows, revision, err := state.ReadFirewallState()
	if err != nil {
		return false, err
	}
	if r.Revision == 0 {
		// An older version prepared this from copies that can be behind. Name
		// what the database holds before anything in it moves.
		r.Revision, r.Moved = revision, true
		if !leaseNewer {
			r.SavedLease = saved
		}
		if err = r.save(dir); err != nil {
			return false, err
		}
	}
	var moved *LeaseCheckpoint
	if leaseNewer {
		err = r.moveLeaseFile(dir, nil)
	} else if sameResetClock(r.databaseLease(), saved) {
		saved.Lease = saved.Lease.Add(-r.Back)
		moved = saved
	}
	if err != nil {
		return false, err
	}
	if !rowsNewer && revision == r.Revision {
		r.moveRows(&rows)
		err = state.ResetFirewallClock(revision, rows, moved)
	} else if moved != nil {
		err = state.SaveLeaseCheckpoint(*moved)
	}
	if err == nil && rowsNewer {
		err = r.moveFile(dir, "state.json", r.State)
	}
	if err != nil {
		return false, err
	}
	return copiesCurrent(dir, state, true)
}

func (r clockReset) databaseLease() *LeaseCheckpoint {
	if r.SavedLease != nil {
		return r.SavedLease
	}
	return r.Lease
}

func sameResetClock(a, b *LeaseCheckpoint) bool {
	return a != nil && b != nil && a.Lease.Equal(b.Lease) && a.BootID == b.BootID && a.SinceBoot == b.SinceBoot
}

func (r clockReset) moveLeaseFile(dir string, saved *LeaseCheckpoint) error {
	lease, stamp, err := readClockResetLease(dir)
	if err != nil {
		return err
	}
	if saved == nil && (lease == nil || stamp != nil && sameResetClock(lease, r.Lease)) {
		// A newer finisher may have recorded the database clock just
		// before losing the database. Its file can still be behind.
		saved = r.databaseLease()
		if saved == nil || !saved.Valid() {
			return nil
		}
	}
	switch {
	case saved != nil && (lease == nil || stamp != nil):
		lease = saved
		if r.Revision == 0 || sameResetClock(r.databaseLease(), saved) {
			lease.Lease = lease.Lease.Add(-r.Back)
		}
	case sameResetClock(r.Lease, lease):
		lease.Lease = lease.Lease.Add(-r.Back)
	default:
		return nil
	}
	// Without our stamp it wins over a clock the reset could not reach, in
	// a database with damaged rows.
	return atomicio.AtomicWriteJSON(filepath.Join(dir, leaseCheckpointFile), 0o600, lease)
}

func (r clockReset) moveFile(dir, name, original string) error {
	if original == "" {
		return nil
	}
	data, err := readClockResetFile(dir, name)
	if errors.Is(err, fs.ErrNotExist) || name != rollbackStateFile && err != nil && !PassingReadError(err) {
		// Settling keeps an unreadable copy and reports the damage.
		return nil
	}
	if err != nil || copyDigest(data) != original {
		return err
	}
	state, stamp, err := DecodeStateFile(data)
	if err != nil {
		return err
	}
	r.moveRows(&state)
	path := filepath.Join(dir, name)
	if stamp == nil || name == rollbackStateFile {
		return atomicio.AtomicWriteJSON(path, 0o600, &state)
	}
	// A copy is still a copy after the reset. Settling must report the
	// loss of the database even if the reset got here first.
	data, err = encodeCopy(state, stamp.Store, stamp.Revision)
	if err != nil {
		return err
	}
	return atomicio.AtomicWrite(path, 0o600, data)
}

func (r clockReset) moveRows(state *FirewallState) {
	now := r.Mark.Add(-r.Back)
	move := func(action string, blocked, expires *time.Time, held *HeldStamp) {
		if held.At.After(now) {
			held.At = held.At.Add(-r.Back)
			if !held.Until.IsZero() {
				held.Until = held.Until.Add(-r.Back)
			}
		}
		wrong := blocked.After(now)
		if expires.IsZero() || (action == "" && !wrong) {
			return
		}
		*expires = expires.Add(-r.Back)
		if wrong || !blocked.Before(*expires) {
			*blocked = blocked.Add(-r.Back)
		}
	}
	for i := range state.Blocked {
		row := &state.Blocked[i]
		move(row.ActionID, &row.BlockedAt, &row.ExpiresAt, &row.Held)
	}
	for i := range state.BlockedNet {
		row := &state.BlockedNet[i]
		move(row.ActionID, &row.BlockedAt, &row.ExpiresAt, &row.Held)
	}
}

// changedByOther reports a readable file without our stamp. Settling will
// take its content over the database's.
func changedByOther(dir, name string) (bool, error) {
	data, err := readClockResetFile(dir, name)
	if PassingReadError(err) {
		return false, err
	}
	if err != nil {
		return false, nil //nolint:nilerr // a missing or unreadable file loses to the database
	}
	var ours *CopyStamp
	if name == leaseCheckpointFile {
		var ck LeaseCheckpoint
		if ck, ours, err = DecodeLeaseFile(data); err == nil && !ck.Valid() {
			return false, nil
		}
	} else {
		_, ours, err = DecodeStateFile(data)
	}
	return err == nil && ours == nil, nil
}

// copiesCurrent reports whether an older version would read what the
// database holds. A file it wrote itself counts: its content will be taken over.
func copiesCurrent(dir string, state ClockResetStore, importing bool) (bool, error) {
	if state.CopyError() != nil {
		return false, nil //nolint:nilerr // the marker must survive a failed copy
	}
	rows, revision, err := state.ReadFirewallState()
	if err != nil {
		return false, err
	}
	saved, err := state.ReadLeaseCheckpoint()
	if err != nil {
		return false, err
	}
	data, err := readClockResetFile(dir, "state.json")
	if PassingReadError(err) {
		return false, err
	}
	if err != nil {
		return false, nil //nolint:nilerr // an unreadable copy is behind
	}
	file, ours, decodeErr := DecodeStateFile(data)
	if decodeErr != nil || ours == nil && !importing || ours != nil && (ours.Revision != revision || !reflect.DeepEqual(file, rows)) {
		return false, nil //nolint:nilerr // settling replaces a damaged copy
	}
	data, err = readClockResetFile(dir, leaseCheckpointFile)
	if errors.Is(err, fs.ErrNotExist) {
		return saved == nil, nil
	}
	if PassingReadError(err) {
		return false, err
	}
	if err != nil {
		return false, nil //nolint:nilerr // an unreadable copy is behind
	}
	lease, stamp, err := DecodeLeaseFile(data)
	return err == nil && lease.Valid() && (stamp == nil && importing || stamp != nil && sameResetClock(&lease, saved)), nil
}

// PassingReadError reports a read that may work next time, such as one
// without a free file descriptor. It says nothing about the file, so a start
// fails and is tried again instead of going on without the saved rows.
func PassingReadError(err error) bool {
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.EIO) && !errors.Is(err, syscall.EISDIR)
}

// Only the state root may be an alias. Pending resets are also read before
// the normal opening of the firewall database and its files.
func openClockResetDir(dir string) (*safepath.Dir, error) {
	base, err := safepath.OpenDir(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = base.Close() }()
	return base.Walk(filepath.Base(dir))
}

func readClockResetFile(dir, name string) ([]byte, error) {
	root, err := openClockResetDir(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, syscall.EISDIR
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return io.ReadAll(file)
}

// readClockResetState reads the rows and their file's digest, empty when
// there is no file.
func readClockResetState(dir, name string) (FirewallState, string, error) {
	var state FirewallState
	data, err := readClockResetFile(dir, name)
	if errors.Is(err, fs.ErrNotExist) {
		return state, "", nil
	}
	if err != nil {
		return state, "", err
	}
	// Older rollbacks use an empty file or {} to mean no saved state.
	if name == rollbackStateFile && (len(data) == 0 || string(data) == "{}") {
		return state, "", nil
	}
	if state, _, err = DecodeStateFile(data); err != nil {
		return state, "", fmt.Errorf("firewall state is unreadable: %w", err)
	}
	return state, copyDigest(data), nil
}

// readClockResetLease reads the lease checkpoint; nil when there is none or
// it is damaged, which the engine reports and ignores.
func readClockResetLease(dir string) (*LeaseCheckpoint, *CopyStamp, error) {
	data, err := readClockResetFile(dir, leaseCheckpointFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	ck, stamp, err := DecodeLeaseFile(data)
	if err != nil || !ck.Valid() {
		return nil, nil, nil //nolint:nilerr // a damaged checkpoint counts as none
	}
	return &ck, stamp, nil
}
