package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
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
}

// PrepareClockReset records that the ledger's clock is about to move back
// from mark by back. Nothing changes yet. Rows that cannot be read refuse it,
// and so do copies that are behind the database: an older version would finish
// the reset on them. Without a state only the files are reset.
func PrepareClockReset(statePath string, state StateStore, back time.Duration, mark time.Time) error {
	dir := filepath.Join(statePath, "firewall")
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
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
		r.Lease, err = readClockResetLease(dir)
	} else {
		var current bool
		if current, err = copiesCurrent(dir, state); err == nil && !current {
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
	_, err := os.Lstat(filepath.Join(statePath, "firewall", clockResetFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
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
func FinishClockReset(statePath string, state StateStore, mark time.Time) error {
	dir := filepath.Join(statePath, "firewall")
	marker := filepath.Join(dir, clockResetFile)
	data, err := os.ReadFile(marker) // #nosec G304 -- fixed name under the operator-configured state path.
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
	if mark.Before(r.Mark) {
		if err = r.moveFile(dir, rollbackStateFile, r.Rollback); err != nil {
			return err
		}
		if state == nil {
			err = errors.Join(r.moveFile(dir, "state.json", r.State), r.moveLeaseFile(dir))
		} else {
			var current bool
			if current, err = r.moveSaved(dir, state); err == nil && !current {
				return nil
			}
		}
		if err != nil {
			return err
		}
	}
	return os.Remove(marker)
}

// moveSaved moves the rows and the clock where settling will read them: each
// in its file if an older version wrote that, else in the database. There the
// revision tells whether the rows moved already, the checkpoint does for the
// clock.
func (r clockReset) moveSaved(dir string, state StateStore) (current bool, err error) {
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
	if r.Revision == 0 {
		// An older version prepared this from copies that can be behind. Name
		// what the database holds before anything in it moves.
		if r.Revision, err = state.FirewallRevision(); err != nil {
			return false, err
		}
		if !leaseNewer {
			r.Lease = saved
		}
		if err = r.save(dir); err != nil {
			return false, err
		}
	}
	if leaseNewer {
		err = r.moveLeaseFile(dir)
	} else if r.names(saved) {
		saved.Lease = saved.Lease.Add(-r.Back)
		err = state.SaveLeaseCheckpoint(*saved)
	}
	if err == nil && rowsNewer {
		err = r.moveFile(dir, "state.json", r.State)
	}
	if err != nil {
		return false, err
	}
	rows, revision, err := state.ReadFirewallState()
	if err != nil {
		return false, err
	}
	if !rowsNewer && revision == r.Revision {
		r.moveRows(&rows)
		if _, err = state.ReplaceFirewallState(revision, rows); err != nil {
			return false, err
		}
	}
	return copiesCurrent(dir, state)
}

func (r clockReset) names(ck *LeaseCheckpoint) bool {
	return ck != nil && r.Lease != nil && ck.Lease.Equal(r.Lease.Lease) && ck.BootID == r.Lease.BootID && ck.SinceBoot == r.Lease.SinceBoot
}

func (r clockReset) moveLeaseFile(dir string) error {
	lease, err := readClockResetLease(dir)
	if err != nil || !r.names(lease) {
		return err
	}
	lease.Lease = lease.Lease.Add(-r.Back)
	// Without our stamp it wins over a clock the reset could not reach, in
	// a database with damaged rows.
	return atomicio.AtomicWriteJSON(filepath.Join(dir, leaseCheckpointFile), 0o600, lease)
}

func (r clockReset) moveFile(dir, name, original string) error {
	if original == "" {
		return nil
	}
	state, sum, err := readClockResetState(dir, name)
	if err != nil || sum != original {
		return err
	}
	r.moveRows(&state)
	return rewriteStateFile(filepath.Join(dir, name), state)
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

// rewriteStateFile replaces a file and keeps our stamp if it had one: a copy
// is still a copy after the reset, and the lost database is still reported.
func rewriteStateFile(path string, content FirewallState) error {
	old, err := os.ReadFile(path) // #nosec G304 -- fixed name under the operator-configured state path.
	if err != nil {
		return err
	}
	_, ours, err := DecodeStateFile(old)
	if err != nil {
		return err
	}
	if ours == nil {
		return atomicio.AtomicWriteJSON(path, 0o600, &content)
	}
	data, err := encodeCopy(content, ours.Store, ours.Revision)
	if err != nil {
		return err
	}
	return atomicio.AtomicWrite(path, 0o600, data)
}

// changedByOther reports a readable file without our stamp. Settling will
// take its content over the database's.
func changedByOther(dir, name string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed name under the operator-configured state path.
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
func copiesCurrent(dir string, state StateStore) (bool, error) {
	revision, err := state.FirewallRevision()
	if err != nil {
		return false, err
	}
	saved, err := state.ReadLeaseCheckpoint()
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "state.json")) // #nosec G304 -- fixed name under the operator-configured state path.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
		return false, err
	}
	if _, ours, decodeErr := DecodeStateFile(data); decodeErr != nil || ours != nil && ours.Revision != revision {
		return false, nil //nolint:nilerr // damage is reported when the files are settled
	}
	newer, err := changedByOther(dir, leaseCheckpointFile)
	if err != nil || newer || saved == nil {
		return err == nil, err
	}
	lease, err := readClockResetLease(dir)
	return err == nil && (clockReset{Lease: lease}).names(saved), err
}

// PassingReadError reports a read that may work next time, such as one
// without a free file descriptor. It says nothing about the file, so a start
// fails and is tried again instead of going on without the saved rows.
func PassingReadError(err error) bool {
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.EIO) && !errors.Is(err, syscall.EISDIR)
}

// readClockResetState reads the rows and their file's digest, empty when
// there is no file.
func readClockResetState(dir, name string) (FirewallState, string, error) {
	var state FirewallState
	data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed name under the operator-configured state path.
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
	if err = json.Unmarshal(data, &state); err != nil {
		return state, "", fmt.Errorf("firewall state is unreadable: %w", err)
	}
	sum := sha256.Sum256(data)
	return state, hex.EncodeToString(sum[:]), nil
}

// readClockResetLease reads the lease checkpoint; nil when there is none or
// it is damaged, which the engine reports and ignores.
func readClockResetLease(dir string) (*LeaseCheckpoint, error) {
	data, err := os.ReadFile(filepath.Join(dir, leaseCheckpointFile)) // #nosec G304 -- fixed name under the operator-configured state path.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ck LeaseCheckpoint
	if json.Unmarshal(data, &ck) != nil || ck.Lease.IsZero() {
		return nil, nil //nolint:nilerr // a damaged checkpoint counts as none
	}
	return &ck, nil
}
