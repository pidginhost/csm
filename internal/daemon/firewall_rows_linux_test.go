//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
	bolt "go.etcd.io/bbolt"
)

func askForRows(t *testing.T, d *Daemon) (control.FirewallStateResult, error) {
	t.Helper()
	got, err := (&ControlListener{d: d}).handleFirewallState(nil)
	if err != nil {
		return control.FirewallStateResult{}, err
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var sent control.FirewallStateResult
	if err = json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	return sent, nil
}

// With the firewall off the daemon still opens the saved lists, retries on
// the maintenance tick, and answers from them.
func TestSavedRowsWithTheFirewallOff(t *testing.T) {
	unproven := false
	d, _, _ := gatedFirewall(t, &unproven)
	d.cfg.Firewall.Enabled = false
	firewall.SetStateSource(d.fwJournal.readRows)
	t.Cleanup(func() { firewall.SetStateSource(store.ReadFirewallRows) })
	applied := false
	d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, open: openedAtLast(1), apply: func(*firewall.Engine) error { applied = true; return nil }})
	if applied || d.fwEngine != nil || d.fwJournal.isOpen() {
		t.Fatalf("applied %t, engine %p, open %t", applied, d.fwEngine, d.fwJournal.isOpen())
	}
	if _, err := d.fwJournal.status(); !errors.Is(err, errRowsFault) {
		t.Fatalf("the fault is not reported: %v", err)
	}
	if got, err := askForRows(t, d); !errors.Is(err, errRowsFault) {
		t.Errorf("the failed open answered with rows %+v, %v", got, err)
	}
	if _, err := firewall.LoadRows(d.cfg.StatePath); !errors.Is(err, errRowsFault) {
		t.Errorf("in-process read lost the fault: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(d.cfg.StatePath, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := firewall.LoadRows(alias); !errors.Is(err, errRowsFault) {
		t.Errorf("an alias for the failed database lost the fault: %v", err)
	}
	if _, err := firewall.LoadRows(t.TempDir()); !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Errorf("an unrelated directory inherited the fault: %v", err)
	}
	for range 2 {
		d.maintainFirewallJournal()
	}
	if !d.fwJournal.isOpen() || d.fwEngine != nil {
		t.Fatal("the tick did not open the saved rows")
	}
	got, err := askForRows(t, d)
	if err != nil || got.Fresh || got.StatePath != d.cfg.StatePath || len(got.State.Blocked) != 3 {
		t.Fatalf("answer = %+v, %v", got, err)
	}
	if rows, err := firewall.LoadRows(d.cfg.StatePath); err != nil || len(rows.Blocked) != 3 {
		t.Errorf("in-process read after retry: %+v, %v", rows, err)
	}
	if rows, err := firewall.LoadRows(alias); err != nil || len(rows.Blocked) != 3 {
		t.Errorf("read through alias after retry: %+v, %v", rows, err)
	}
	d.fwJournal.close()
	d.maintainFirewallJournal()
	if d.fwJournal.db != nil {
		t.Fatal("opened again after the shutdown")
	}
}

func TestSavedRowsOfAFreshHost(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	start()
	if got, err := askForRows(t, d); err != nil || !got.Fresh || len(got.State.Blocked) != 0 {
		t.Fatalf("answer = %+v, %v", got, err)
	}
}

// Every row goes out, the unverified ones too: the command decides.
func TestDaemonSendsUnverifiedRows(t *testing.T) {
	unproven := false
	d, _, start := gatedFirewall(t, &unproven)
	start()
	saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.80", Unverified: true}}})
	if got, err := askForRows(t, d); err != nil || len(got.State.Blocked) != 1 || !got.State.Blocked[0].Unverified {
		t.Fatalf("answer = %+v, %v", got, err)
	}
}

// A newer CSM's database is left alone, and nobody takes the copy for it.
func TestStartupWithANewerDatabase(t *testing.T) {
	unproven := false
	d, state, _ := gatedFirewall(t, &unproven)
	db, _, err := store.OpenFirewall(d.cfg.StatePath, nil)
	if err == nil {
		err = db.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(state), store.FirewallJournalName)
	raw, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = raw.Update(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if b.Get([]byte("meta")) == nil {
				return nil
			}
			return b.Put([]byte("meta"), []byte(`{"version":99}`))
		})
	})
	if err = errors.Join(err, raw.Close()); err != nil {
		t.Fatal(err)
	}
	before := mustRead(t, path)
	d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: func(*firewall.Engine) error { return nil }})
	if d.fwEngine != nil || !strings.Contains(d.fwStartupError, "99") {
		t.Fatalf("engine %p, startup error %q", d.fwEngine, d.fwStartupError)
	}
	if got, err := askForRows(t, d); err == nil {
		t.Fatalf("answered %+v", got)
	}
	if string(mustRead(t, path)) != string(before) {
		t.Fatal("the newer database was changed")
	}
}

func TestDaemonReadsItsOpenDatabaseAfterStateLinkChanges(t *testing.T) {
	unproven := false
	d, _, start := gatedFirewall(t, &unproven)
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(d.cfg.StatePath, link); err != nil {
		t.Fatal(err)
	}
	d.cfg.StatePath = link
	start()
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	got, err := askForRows(t, d)
	if err != nil || got.Fresh || len(got.State.Blocked) != 3 {
		t.Fatalf("read a different directory: %+v, %v", got, err)
	}
}
