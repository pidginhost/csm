package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// PrepareFirewallDowngrade makes sure that a version without the firewall
// database finds the saved rows and clock in the files it reads. It returns a
// line for the operator. The caller holds the state lock and no daemon runs.
func PrepareFirewallDowngrade(statePath string) (string, error) {
	ledgerMark := func() (time.Time, error) {
		_, at, readErr := readLedgerPosition(filepath.Join(statePath, "csm.db"), true)
		return at, readErr
	}
	if err := FinishFirewallClockReset(statePath, ledgerMark); err != nil {
		return "", err
	}
	var note string
	err := viewFirewall(statePath, func(db *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
		// A pending damage report in a usable database is not permission
		// to downgrade using copies its unfinished import never verified.
		absent := condition == firewallDBNew && db.db == nil
		if !absent && condition != firewallDBDamaged {
			return checkFirewallDamage(db, condition, f)
		}
		if f.leaseErr != nil && !errors.Is(f.leaseErr, fs.ErrNotExist) {
			return fmt.Errorf("%w: the saved firewall clock is damaged: %w", firewall.ErrStateCorrupt, f.leaseErr)
		}
		legacy := absent && f.stateStamp == nil
		if legacy {
			if err := checkFirewallDamage(db, condition, f); err != nil {
				return err
			}
			note = "no firewall database on this host: an older version finds its own files"
			if f.stateErr != nil && f.lease == nil {
				return nil
			}
		} else if f.stateErr != nil {
			return checkFirewallDamage(db, condition, f)
		}
		if !absent && db != nil && (f.lease == nil || f.leaseStamp != nil) {
			saved, readErr := db.ReadLeaseCheckpoint()
			if readErr != nil && !errors.Is(readErr, firewall.ErrStateCorrupt) {
				return readErr
			}
			if saved != nil && (f.lease == nil || !sameStoredRow(f.lease, saved)) {
				return fmt.Errorf("%w: the firewall clock copy is behind the damaged database; start CSM once to recover it", firewall.ErrStateCorrupt)
			}
		}
		dir, openErr := openFirewallDir(statePath)
		if openErr != nil {
			return openErr
		}
		defer func() { _ = dir.Close() }()
		// The last writer may have crashed after renaming a copy.
		// There is no usable database to refresh it from.
		if err := syncCopyDirectory(dir); err != nil || legacy {
			return err
		}
		info, statErr := dir.Stat(firewallStateCopy)
		if statErr != nil {
			return statErr
		}
		note = fmt.Sprintf("the firewall database is damaged or missing: an older version continues with the rows saved in %s at %s",
			filepath.Join(statePath, firewallStatePath), info.ModTime().UTC().Format(time.RFC3339))
		return nil
	})
	if err != nil {
		return "", err
	}
	if note != "" {
		return note, nil
	}
	db, _, err := OpenFirewall(statePath, ledgerMark)
	if err != nil {
		return "", err
	}
	if err = errors.Join(db.RefreshCopy(), db.Close()); err != nil {
		return "", err
	}
	return "the copy of the saved firewall rows for older versions is current", nil
}
