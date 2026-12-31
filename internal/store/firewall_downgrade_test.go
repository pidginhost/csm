package store

import (
	"errors"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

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
