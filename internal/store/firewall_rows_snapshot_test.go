package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
	bolt "go.etcd.io/bbolt"
)

func TestFirewallSnapshotsKeepRowsAndClock(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "firewall")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	d := openTestJournal(t, src)
	if err := d.BeginFirewallAction(journalRecord("pending", time.Now())); err != nil {
		t.Fatal(err)
	}
	d = reopenTestJournal(t, d, src)
	if _, rev, err := d.ReadFirewallState(); !errors.Is(err, firewall.ErrStateUninitialized) || rev != 0 {
		t.Fatalf("journal alone has revision %d, %v", rev, err)
	}
	clock := firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}
	if err := d.SaveLeaseCheckpoint(clock); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReplaceFirewallState(0, manyBlocks(1)); err != nil {
		t.Fatal(err)
	}
	id := d.StoreID()
	check := func(target string) {
		t.Helper()
		copyDB := openTestJournal(t, target)
		assertFirewallSnapshot(t, copyDB, statetest.Sample(), 2)
		if got, err := copyDB.ReadLeaseCheckpoint(); err != nil || got == nil || *got != clock || copyDB.StoreID() != id {
			t.Fatalf("snapshot clock = %+v, %v, store %q", got, err, copyDB.StoreID())
		}
		if rec, err := copyDB.FirewallActionRecord("pending"); err != nil || rec.Phase != firewall.JournalSuperseded || rec.AuditPending {
			t.Fatalf("snapshot action = %q, pending %v, %v", rec.Phase, rec.AuditPending, err)
		}
	}
	live := t.TempDir()
	pins := 0
	err := d.SnapshotWithState(filepath.Join(live, FirewallJournalName), func() error {
		pins++
		if pins == 1 {
			_, err := d.ReplaceFirewallState(1, statetest.Sample())
			return err
		}
		return nil
	})
	if err != nil || pins != 2 {
		t.Fatalf("snapshot after %d pins: %v", pins, err)
	}
	check(live)
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	offline := t.TempDir()
	if copied, err := CopyFirewallJournal(dir, filepath.Join(offline, FirewallJournalName)); err != nil || !copied {
		t.Fatalf("copied = %v, %v", copied, err)
	}
	check(offline)
	if rec, err := openTestJournal(t, src).FirewallActionRecord("pending"); err != nil || rec.Phase != firewall.JournalPlanned {
		t.Fatalf("source action = %q, %v", rec.Phase, err)
	}
}

func TestFirewallSnapshotRefusesUnusableStateBeforeDisarming(t *testing.T) {
	for _, damage := range []string{"newer format", "bad row", "bad clock"} {
		t.Run(damage, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "firewall")
			if err := os.Mkdir(src, 0o700); err != nil {
				t.Fatal(err)
			}
			d := openTestJournal(t, src)
			if err := d.BeginFirewallAction(journalRecord("pending", time.Now())); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
				t.Fatal(err)
			}
			want := firewall.ErrStateCorrupt
			if err := d.db.Update(func(tx *bolt.Tx) error {
				switch damage {
				case "newer format":
					want = firewall.ErrStateUnsupported
					return changeRowMeta(tx, func(m *firewallMeta) { m.Version++ })
				case "bad clock":
					return tx.Bucket(firewallMetaBucket).Put(firewallLeaseKey, []byte("damaged"))
				default:
					return putFirst(tx.Bucket(firewallRowBuckets[0]), []byte("damaged"))
				}
			}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(src, FirewallJournalName)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			if err := d.SnapshotWithState(filepath.Join(dest, "live"), nil); !errors.Is(err, want) {
				t.Errorf("live snapshot: %v", err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if copied, err := CopyFirewallJournal(dir, filepath.Join(dest, "offline")); !errors.Is(err, want) || copied {
				t.Errorf("offline snapshot = %v, %v", copied, err)
			}
			if entries, err := os.ReadDir(dest); err != nil || len(entries) != 0 {
				t.Errorf("failed snapshots left %v, %v", entries, err)
			}
			if err := DisarmFirewallJournalSnapshot(path); !errors.Is(err, want) {
				t.Errorf("disarm: %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("unusable database changed: %v", err)
			}
		})
	}
}

func TestNewerFirewallFormatWithUnsyncedFreelistStaysUntouched(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, manyBlocks(1)); err != nil {
		t.Fatal(err)
	}
	d.db.NoFreelistSync = true
	if err := d.db.Update(func(tx *bolt.Tx) error {
		return changeRowMeta(tx, func(m *firewallMeta) { m.Version++ })
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.BeginFirewallAction(journalRecord("pending", time.Now())); !errors.Is(err, firewall.ErrStateUnsupported) {
		t.Errorf("journal write on a newer database: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FirewallJournalName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wantUnsupportedFirewallDB(t, dir)
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("newer file changed: %v", err)
	}
}

func TestNewerFirewallFormatPrecedesJournalLayout(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, manyBlocks(1)); err != nil {
		t.Fatal(err)
	}
	if err := d.db.Update(func(tx *bolt.Tx) error {
		if err := changeRowMeta(tx, func(m *firewallMeta) { m.Version++ }); err != nil {
			return err
		}
		return tx.DeleteBucket(journalOpen)
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FirewallJournalName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wantUnsupportedFirewallDB(t, dir)
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("newer file changed: %v", err)
	}
}

func TestCopyCannotOmitRowsWithADamagedJournal(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "firewall")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	d := openTestJournal(t, src)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	if err := d.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(journalOpen) }); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), FirewallJournalName)
	copied, err := CopyFirewallJournal(dir, dest)
	if copied || err == nil || warnDamagedJournal(err) {
		t.Fatalf("backup could silently omit saved rows: copied %v, %v", copied, err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("unexpected snapshot: %v", err)
	}
}
