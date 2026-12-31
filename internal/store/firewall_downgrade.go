package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// PrepareFirewallDowngrade makes sure that a version without the firewall
// database finds the saved rows and clock in the files it reads. It returns a
// line for the operator. The caller holds the state lock and no daemon runs.
func PrepareFirewallDowngrade(statePath string) (string, error) {
	if _, err := os.Lstat(filepath.Join(statePath, FirewallJournalPath)); errors.Is(err, fs.ErrNotExist) {
		return "no firewall database on this host: an older version finds its own files", nil
	} else if err != nil {
		return "", err
	}
	err := CheckFirewall(statePath)
	if errors.Is(err, firewall.ErrStateCorrupt) && !errors.Is(err, firewall.ErrStateUnsupported) {
		// The daemon reports damage and keeps the files. Here it only
		// matters what the older version is going to read.
		dir, openErr := openFirewallDir(statePath)
		if openErr != nil {
			return "", errors.Join(err, openErr)
		}
		defer func() { _ = dir.Close() }()
		f, readErr := readFirewallFiles(dir)
		if readErr != nil || f.stateErr != nil || f.leaseErr != nil && !errors.Is(f.leaseErr, fs.ErrNotExist) {
			return "", errors.Join(err, readErr)
		}
		info, statErr := dir.Stat(firewallStateCopy)
		if statErr != nil {
			return "", errors.Join(err, statErr)
		}
		return fmt.Sprintf("the firewall database is damaged: an older version continues with the rows saved in %s at %s",
			filepath.Join(statePath, firewallStatePath), info.ModTime().UTC().Format(time.RFC3339)), nil
	}
	if err != nil {
		return "", err
	}
	db, _, err := OpenFirewall(statePath, func() (time.Time, error) {
		_, at, readErr := readLedgerPosition(filepath.Join(statePath, "csm.db"), true)
		return at, readErr
	})
	if err != nil {
		return "", err
	}
	return "the copy of the saved firewall rows for older versions is current", errors.Join(db.RefreshCopy(), db.Close())
}
