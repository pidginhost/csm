package store

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

func TestArchiveImportFirewallWithoutPersistedFreelist(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		name := "accepted"
		if damaged {
			name = "refused"
		}
		t.Run(name, func(t *testing.T) {
			sourcePath, source := firewallSnapshotHost(t, completeFirewallState(), "from-archive")
			archive := exportFirewallArchive(t, source, sourcePath)
			targetPath, target := firewallSnapshotHost(t, targetFirewallState(), "local")
			if damaged {
				damageFirewallSnapshot(t, target)
			}
			target.bolt.NoFreelistSync = true
			if err := target.bolt.Update(func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(fwRollbackBucket)).Put([]byte(fwRollbackKey), []byte("local pending"))
			}); err != nil {
				t.Fatal(err)
			}
			if err := target.Close(); err != nil {
				t.Fatal(err)
			}
			before := readFirewallImportImage(t, targetPath)
			err := importFirewallArchive(archive, targetPath)
			if damaged {
				if !errors.Is(err, firewall.ErrStateCorrupt) {
					t.Fatalf("damaged target refusal = %v", err)
				}
				assertFirewallImportUnchanged(t, targetPath, before)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			after := readFirewallImportImage(t, targetPath)
			if after.txid != before.txid+1 {
				t.Errorf("import committed %d transactions, want one", after.txid-before.txid)
			}
			// A successful import must persist the freelist in its own commit,
			// rather than making the next ordinary writer finish the import.
			reopened, err := bolt.Open(filepath.Join(targetPath, "csm.db"), 0600, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			assertFirewallImportUnchanged(t, targetPath, after)
		})
	}
}
