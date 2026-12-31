package store

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/safepath"
)

// The copies older versions read, beside the database. CSM itself never
// answers from them.
const (
	firewallStateCopy = "state.json"
	firewallLeaseCopy = "lease.json"
)

// readFirewallCopy lets tests damage what a refresh reads back.
var readFirewallCopy = func(dir *safepath.Dir, name string) ([]byte, error) {
	f, err := dir.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, syscall.EISDIR
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", f.Name())
	}
	return io.ReadAll(f)
}

// firewallCopyWrite, if set, replaces writing a copy in tests.
var firewallCopyWrite func(dir *safepath.Dir, name string, data []byte) error

// syncFirewallCopies makes replaced copies survive a power cut. Tests watch it.
var syncFirewallCopies = (*safepath.Dir).Sync

func writeFirewallCopy(dir *safepath.Dir, name string, data []byte) error {
	if err := replaceFirewallCopy(dir, name, data); err != nil {
		return err
	}
	return dir.Sync()
}

// replaceFirewallCopy syncs the content, not the rename: a power cut leaves
// the previous file or the new one. Keep the temporary file and the rename
// beside the locked database even if the configured state path is a symlink
// and its destination changes.
func replaceFirewallCopy(dir *safepath.Dir, name string, data []byte) error {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	tmp := fmt.Sprintf(".%s.%d.tmp", name, binary.BigEndian.Uint64(nonce[:]))
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = dir.ReplaceTo(tmp, dir, name)
	}
	if err != nil {
		return errors.Join(err, dir.Remove(tmp))
	}
	return nil
}

// A directory sync covers both renames. Retrying it can clear a sync error
// on either file, but cannot repair a failed write.
type firewallCopies struct{ state, lease, syncErr error }

func syncCopyDirectory(dir *safepath.Dir) error {
	if err := syncFirewallCopies(dir); err != nil {
		return fmt.Errorf("syncing the firewall copies: %w", err)
	}
	return nil
}

// CopyError is nil while both copies are current.
func (j *FirewallDB) CopyError() error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	return j.copies.err()
}

func (c firewallCopies) err() error { return errors.Join(c.lease, c.state, c.syncErr) }

// RefreshCopy writes both copies again and compares them with what was meant
// to be written. Without saved rows there is nothing to copy.
func (j *FirewallDB) RefreshCopy() error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	if j.dir == nil {
		return os.ErrClosed
	}
	return j.copyLocked(true, true, true)
}

// copyLocked writes the clock before the rows. Rows alone skip the directory
// sync: their change is in the database already, and the next start replaces
// an older copy. A failure is logged once until both copies are current
// again, and never names a row.
func (j *FirewallDB) copyLocked(lease, state, verify bool) error {
	if j.dir == nil {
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
		// A later change can repair a failed copy before the maintenance
		// tick. Keep reporting the fault until the repair is durable.
		if lease || next.state == nil && (j.copies.state != nil || j.copies.syncErr != nil) {
			next.syncErr = syncCopyDirectory(j.dir)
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
	data, err := encode()
	if err == nil && data != nil {
		write := firewallCopyWrite
		if write == nil {
			write = replaceFirewallCopy
		}
		err = write(j.dir, name, data)
	}
	if err == nil && data != nil && verify {
		var written []byte
		written, err = readFirewallCopy(j.dir, name)
		if err == nil && !bytes.Equal(written, data) {
			err = errors.New("read back different content")
		}
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", name, err)
	}
	return nil
}
