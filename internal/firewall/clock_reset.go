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
// mark before the move, and the rows and lease checkpoint as they were.
type clockReset struct {
	Back     time.Duration    `json:"back"`
	Mark     time.Time        `json:"mark"`
	State    string           `json:"state_sha256,omitempty"`
	Rollback string           `json:"rollback_sha256,omitempty"`
	Lease    *LeaseCheckpoint `json:"lease,omitempty"`
}

// PrepareClockReset records that the ledger's clock is about to move back
// from mark by back. Nothing changes yet. Rows that cannot be read refuse it.
func PrepareClockReset(statePath string, back time.Duration, mark time.Time) error {
	dir := filepath.Join(statePath, "firewall")
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, sum, err := readClockResetState(dir, "state.json")
	if err != nil {
		return err
	}
	_, rollback, err := readClockResetState(dir, rollbackStateFile)
	if err != nil {
		return err
	}
	lease, err := readClockResetLease(dir)
	if err != nil {
		return err
	}
	return atomicio.AtomicWriteJSON(filepath.Join(dir, clockResetFile), 0o600, clockReset{Back: back, Mark: mark, State: sum, Rollback: rollback, Lease: lease})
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
// the wrong clock. Each file moves once, whatever interrupted the last try.
// The caller holds the state lock; no engine has read the files yet.
func FinishClockReset(statePath string, mark time.Time) error {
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
		if err = r.moveRows(dir); err != nil {
			return err
		}
	}
	return os.Remove(marker)
}

func (r clockReset) moveRows(dir string) error {
	if err := r.moveState(dir, "state.json", r.State); err != nil {
		return err
	}
	if err := r.moveState(dir, rollbackStateFile, r.Rollback); err != nil {
		return err
	}
	lease, err := readClockResetLease(dir)
	if err != nil || lease == nil || r.Lease == nil || !lease.Lease.Equal(r.Lease.Lease) || lease.BootID != r.Lease.BootID || lease.SinceBoot != r.Lease.SinceBoot {
		return err
	}
	lease.Lease = lease.Lease.Add(-r.Back)
	return atomicio.AtomicWriteJSON(filepath.Join(dir, leaseCheckpointFile), 0o600, lease)
}

func (r clockReset) moveState(dir, name, original string) error {
	if original == "" {
		return nil
	}
	state, sum, err := readClockResetState(dir, name)
	if err != nil || sum != original {
		return err
	}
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
	return atomicio.AtomicWriteJSON(filepath.Join(dir, name), 0o600, &state)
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
