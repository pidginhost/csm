package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// The copies older versions read, beside the database. CSM itself never
// answers from them.
const (
	firewallStateCopy = "state.json"
	firewallLeaseCopy = "lease.json"
)

// readFirewallCopy lets tests damage what a refresh reads back.
var readFirewallCopy = os.ReadFile

// firewallCopyWrite, if set, replaces writing a copy in tests.
var firewallCopyWrite func(path string, perm os.FileMode, data []byte) error

// firewallCopies tells which copy may be behind, and why. There is one file
// of each kind, replaced in place.
type firewallCopies struct{ state, lease error }

// CopyError is nil while both copies are current.
func (j *FirewallDB) CopyError() error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	return j.copies.err()
}

func (c firewallCopies) err() error { return errors.Join(c.lease, c.state) }

// RefreshCopy writes both copies again and compares them with what was meant
// to be written. Without saved rows there is nothing to copy.
func (j *FirewallDB) RefreshCopy() error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	return j.copyLocked(true, true, true)
}

// copyLocked writes the clock before the rows. A failure is logged once
// until both copies are current again, and never names a row.
func (j *FirewallDB) copyLocked(lease, state, verify bool) error {
	if j.dir == "" {
		return nil
	}
	rows, err := j.committedLocked()
	if errors.Is(err, firewall.ErrStateUninitialized) {
		return nil
	}
	next := j.copies
	if err != nil {
		next.state = fmt.Errorf("reading the saved rows: %w", err)
	} else {
		if lease {
			next.lease = j.writeCopy(firewallLeaseCopy, verify, func() ([]byte, error) {
				ck, readErr := j.ReadLeaseCheckpoint()
				if readErr != nil || ck == nil {
					return nil, readErr
				}
				return firewall.EncodeLeaseCopy(*ck, rows.meta.Store, rows.meta.Revision)
			})
		}
		if state {
			next.state = j.writeCopy(firewallStateCopy, verify, func() ([]byte, error) {
				return firewall.EncodeStateCopy(rows.state, rows.meta.Store, rows.meta.Revision)
			})
		}
	}
	return j.setCopiesLocked(next)
}

func (j *FirewallDB) setCopiesLocked(next firewallCopies) error {
	err := next.err()
	if err != nil && j.copies.err() == nil {
		csmlog.Warn("the copy of the firewall state for older versions is behind", "err", err)
	}
	j.copies = next
	return err
}

func (j *FirewallDB) writeCopy(name string, verify bool, encode func() ([]byte, error)) error {
	path := filepath.Join(j.dir, name)
	data, err := encode()
	if err == nil && data != nil {
		write := firewallCopyWrite
		if write == nil {
			write = atomicio.AtomicWrite
		}
		err = write(path, 0o600, data)
	}
	if err == nil && data != nil && verify {
		var written []byte
		written, err = readFirewallCopy(path)
		if err == nil && !bytes.Equal(written, data) {
			err = errors.New("read back different content")
		}
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}
