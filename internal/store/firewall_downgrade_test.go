package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

func TestPrepareDowngradeCannotApproveAnUnfinishedRecovery(t *testing.T) {
	h, d := newResetHost(t)
	if err := errors.Join(d.Close(), os.Remove(filepath.Join(h.dir, FirewallJournalName))); err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return errCrash }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if _, _, err := OpenFirewall(h.path, noMark); !errors.Is(err, errCrash) {
		t.Fatalf("unfinished recovery: %v", err)
	}
	before := filesOf(t, h.dir)
	if note, err := PrepareFirewallDowngrade(h.path); !errors.Is(err, firewall.ErrStateCorrupt) {
		t.Errorf("approved unfinished copies: %q, %v", note, err)
	}
	if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
		t.Error("changed files during the refusal")
	}
}

func TestPrepareDowngradeRefusesBadFilesWithoutDatabase(t *testing.T) {
	for _, name := range []string{firewallStateCopy, firewallLeaseCopy, "clock_reset.json"} {
		h := newSettleHost(t, "absent")
		h.write(t, name, []byte("{"), nil)
		if note, err := PrepareFirewallDowngrade(h.path); err == nil {
			t.Errorf("approved damaged %s: %q", name, note)
		}
	}
}

func TestPrepareDowngradeChecksResetBesideDamagedDatabase(t *testing.T) {
	h, d := newResetHost(t)
	h.olderMarker(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.write(t, FirewallJournalName, nil, nil)
	if note, err := PrepareFirewallDowngrade(h.path); err == nil {
		t.Fatalf("no ledger to check the reset against: %q", note)
	}
}

func TestPrepareDowngradeChecksReadableDatabaseClock(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return putFirst(tx.Bucket(firewallRowBuckets[0]), []byte("{}")) })
	data, err := firewall.EncodeLeaseCopy(resetClock(resetBack), "prior", 1)
	h.write(t, firewallLeaseCopy, data, err)
	if note, err := PrepareFirewallDowngrade(h.path); err == nil {
		if files, err := h.files(t); err != nil || files.lease == nil || *files.lease != resetClock(0) {
			t.Fatalf("approved a stale clock: %q, %v, %v", note, files.lease, err)
		}
	}
}

// Only the version that wrote a database knows whether its copies are
// current. One that cannot read it must not vouch for them.
func TestPrepareDowngradeRefusesANewerDatabase(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error {
		return tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, []byte(`{"version":2}`))
	})
	if note, err := PrepareFirewallDowngrade(h.path); !errors.Is(err, firewall.ErrStateUnsupported) {
		t.Fatalf("answer = %q, %v", note, err)
	}
}

// With a damaged database the clock an older version reads counts too.
func TestPrepareDowngradeChecksTheClockBesideADamagedDatabase(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.write(t, "firewall.db", make([]byte, 8192), nil)
	if note, err := PrepareFirewallDowngrade(h.path); err != nil {
		t.Fatalf("answer = %q, %v", note, err)
	}
	h.write(t, "lease.json", []byte("{"), nil)
	if note, err := PrepareFirewallDowngrade(h.path); !errors.Is(err, firewall.ErrStateCorrupt) {
		t.Fatalf("answer = %q, %v", note, err)
	}
}

func TestPrepareDowngradeNeedsAWrittenCopy(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	full := errors.New("disk full")
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return full }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if note, err := PrepareFirewallDowngrade(h.path); !errors.Is(err, full) {
		t.Fatalf("answer = %q, %v", note, err)
	}
}

func TestPrepareDowngradeCannotLoseClockAfterJournalDamage(t *testing.T) {
	h, d := newResetHost(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return tx.DeleteBucket(journalOrder) })
	data, err := firewall.EncodeLeaseCopy(resetClock(resetBack), "prior", 1)
	h.write(t, firewallLeaseCopy, data, err)
	if note, err := PrepareFirewallDowngrade(h.path); !errors.Is(err, firewall.ErrStateCorrupt) {
		t.Fatalf("approved a stale clock after journal damage: %q, %v", note, err)
	}
}
