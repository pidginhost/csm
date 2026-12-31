package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
	bolt "go.etcd.io/bbolt"
	boltErrors "go.etcd.io/bbolt/errors"
)

func reopenTestJournal(t *testing.T, d *FirewallDB, dir string) *FirewallDB {
	t.Helper()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	return openTestJournal(t, dir)
}

func TestFirewallDBKeepsTheContract(t *testing.T) {
	statetest.Run(t, func(t *testing.T) (firewall.StateStore, func() firewall.StateStore) {
		dir := t.TempDir()
		d := openTestJournal(t, dir)
		return d, func() firewall.StateStore {
			d = reopenTestJournal(t, d, dir)
			return d
		}
	})
}

func manyBlocks(n int) firewall.FirewallState {
	state := firewall.FirewallState{Blocked: make([]firewall.BlockedEntry, n)}
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	for i := range state.Blocked {
		state.Blocked[i] = firewall.BlockedEntry{IP: fmt.Sprintf("2001:db8::%x", i+1), Reason: "row", BlockedAt: at}
	}
	return state
}

func TestChangedRowWritesOnlyThatRow(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	const n = 20000
	if _, err := d.ReplaceFirewallState(0, manyBlocks(n)); err != nil {
		t.Fatal(err)
	}
	extra := firewall.BlockedEntry{IP: "192.0.2.1", Reason: "new"}
	for name, c := range map[string]struct {
		change       func(*firewall.FirewallState)
		puts, deleds int
	}{
		"nothing":            {func(*firewall.FirewallState) {}, 0, 0},
		"one reason":         {func(s *firewall.FirewallState) { s.Blocked[n/2].Reason = "changed" }, 1, 0},
		"one more":           {func(s *firewall.FirewallState) { s.Blocked = append(s.Blocked, extra) }, 1, 0},
		"one less":           {func(s *firewall.FirewallState) { s.Blocked = append(s.Blocked[:n/2], s.Blocked[n/2+1:]...) }, 0, 1},
		"one out and one in": {func(s *firewall.FirewallState) { s.Blocked = append(s.Blocked[1:], extra) }, 1, 1},
		"same time, other location": {func(s *firewall.FirewallState) {
			s.Blocked[5].BlockedAt = s.Blocked[5].BlockedAt.In(time.FixedZone("", 0)).UTC()
		}, 0, 0},
	} {
		_, rev, err := d.ReadFirewallState()
		if err != nil {
			t.Fatal(err)
		}
		if rev, err = d.ReplaceFirewallState(rev, manyBlocks(n)); err != nil {
			t.Fatal(err)
		}
		state := manyBlocks(n)
		c.change(&state)
		puts, deleds := 0, 0
		firewallRowWritten = func(deleted bool) {
			if deleted {
				deleds++
			} else {
				puts++
			}
		}
		_, err = d.ReplaceFirewallState(rev, state)
		firewallRowWritten = nil
		if err != nil || puts != c.puts || deleds != c.deleds {
			t.Fatalf("%s: %d rows written, %d deleted, %v; want %d and %d", name, puts, deleds, err, c.puts, c.deleds)
		}
	}
}

// Damage is made behind the store's back and read by a fresh one.
func damageFirewallDB(t *testing.T, dir string, change func(*bolt.Tx) error) {
	t.Helper()
	b, err := bolt.Open(filepath.Join(dir, FirewallJournalName), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(b.Update(change), b.Close()); err != nil {
		t.Fatal(err)
	}
}

func TestDamagedRowIsNeverPartlyRead(t *testing.T) {
	flip := func(b *bolt.Bucket, at int) error {
		k, v := b.Cursor().First()
		v = bytes.Clone(v)
		v[(at+len(v))%len(v)] ^= 1
		return b.Put(bytes.Clone(k), v)
	}
	damages := map[string]func(*bolt.Tx, []byte) error{
		"checksum":    func(tx *bolt.Tx, n []byte) error { return flip(tx.Bucket(n), 0) },
		"content":     func(tx *bolt.Tx, n []byte) error { return flip(tx.Bucket(n), -3) },
		"short value": func(tx *bolt.Tx, n []byte) error { return putFirst(tx.Bucket(n), []byte("{}")) },
		"dropped row": func(tx *bolt.Tx, n []byte) error {
			k, _ := tx.Bucket(n).Cursor().First()
			return tx.Bucket(n).Delete(k)
		},
		"missing bucket": func(tx *bolt.Tx, n []byte) error { return tx.DeleteBucket(n) },
		"nested bucket":  func(tx *bolt.Tx, n []byte) error { _, err := tx.Bucket(n).CreateBucket([]byte("nested!!")); return err },
		"copied row": func(tx *bolt.Tx, n []byte) error {
			_, v := tx.Bucket(n).Cursor().First() // past the last key in use
			return tx.Bucket(n).Put([]byte("\x00\x00\x00\x00\x00\x00\xff\xff"), bytes.Clone(v))
		},
		"moved row": func(tx *bolt.Tx, n []byte) error {
			b := tx.Bucket(n)
			k, v := b.Cursor().First()
			k, v = bytes.Clone(k), bytes.Clone(v)
			return errors.Join(b.Delete(k), b.Put(make([]byte, 8), v))
		},
	}
	damages["key never given out"] = func(tx *bolt.Tx, n []byte) error {
		b := tx.Bucket(n)
		k, v := b.Cursor().First()
		content := bytes.Clone(v[32:])
		key := rowKey(1000)
		return errors.Join(b.Delete(bytes.Clone(k)), b.Put(key, rowValue(key, content)))
	}
	for _, bucket := range firewallRowBuckets {
		for name, damage := range damages {
			t.Run(string(bucket)+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				d := openTestJournal(t, dir)
				if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
					t.Fatal(err)
				}
				_ = d.Close()
				damageFirewallDB(t, dir, func(tx *bolt.Tx) error { return damage(tx, bucket) })
				wantUnusableRows(t, openTestJournal(t, dir), firewall.ErrStateCorrupt)
			})
		}
	}
}

func putFirst(b *bolt.Bucket, value []byte) error {
	k, _ := b.Cursor().First()
	return b.Put(bytes.Clone(k), value)
}

// wantUnusableRows checks that nothing is read from, or written over, d.
func wantUnusableRows(t *testing.T, d *FirewallDB, want error) {
	t.Helper()
	got, rev, err := d.ReadFirewallState()
	if !errors.Is(err, want) || rev != 0 || !reflect.DeepEqual(got, firewall.FirewallState{}) {
		t.Fatalf("read = %+v, %d, %v; want only %v", got, rev, err, want)
	}
	if rev, err := d.FirewallRevision(); !errors.Is(err, want) || rev != 0 {
		t.Fatalf("revision = %d, %v; want %v", rev, err, want)
	}
	for _, expected := range []uint64{0, 1} {
		if rev, err := d.ReplaceFirewallState(expected, firewall.FirewallState{}); !errors.Is(err, want) || rev != 0 {
			t.Fatalf("replace at %d = %d, %v; want %v", expected, rev, err, want)
		}
	}
}

func TestDamagedMetaIsRefused(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"revision":   func(m map[string]any) { m["revision"] = 7 },
		"store":      func(m map[string]any) { m["store"] = "other" },
		"no store":   func(m map[string]any) { delete(m, "store") },
		"rows":       func(m map[string]any) { m["collections"] = []any{} },
		"no version": func(m map[string]any) { delete(m, "version") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			d := openTestJournal(t, dir)
			if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
				t.Fatal(err)
			}
			_ = d.Close()
			damageFirewallDB(t, dir, func(tx *bolt.Tx) error {
				return editFirewallMeta(tx, change)
			})
			wantUnusableRows(t, openTestJournal(t, dir), firewall.ErrStateCorrupt)
		})
	}
	t.Run("not JSON", func(t *testing.T) {
		dir := t.TempDir()
		d := openTestJournal(t, dir)
		if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
			t.Fatal(err)
		}
		_ = d.Close()
		damageFirewallDB(t, dir, func(tx *bolt.Tx) error {
			return tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, []byte("{"))
		})
		wantUnusableRows(t, openTestJournal(t, dir), firewall.ErrStateCorrupt)
	})
	t.Run("rows without a meta record", func(t *testing.T) {
		dir := t.TempDir()
		d := openTestJournal(t, dir)
		if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
			t.Fatal(err)
		}
		_ = d.Close()
		damageFirewallDB(t, dir, func(tx *bolt.Tx) error {
			return tx.Bucket(firewallMetaBucket).Delete(firewallMetaKey)
		})
		wantUnusableRows(t, openTestJournal(t, dir), firewall.ErrStateCorrupt)
	})
}

func editFirewallMeta(tx *bolt.Tx, change func(map[string]any)) error {
	b := tx.Bucket(firewallMetaBucket)
	var m map[string]any
	if err := json.Unmarshal(b.Get(firewallMetaKey), &m); err != nil {
		return err
	}
	change(m)
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return b.Put(firewallMetaKey, raw)
}

func TestNewerFormatIsRefused(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	// Only the version belongs to every format.
	damageFirewallDB(t, dir, func(tx *bolt.Tx) error {
		return tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, []byte(`{"version":2,"revision":"other","collections":{}}`))
	})
	path := filepath.Join(dir, FirewallJournalName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d = openTestJournal(t, dir)
	wantUnusableRows(t, d, firewall.ErrStateUnsupported)
	if err = d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Now(), BootID: "boot"}); !errors.Is(err, firewall.ErrStateUnsupported) {
		t.Fatalf("clock saved over a newer format: %v", err)
	}
	_ = d.Close()
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a newer database was changed, %v", err)
	}
}

func TestDamagedClockIsRefused(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if err := d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	damageFirewallDB(t, dir, func(tx *bolt.Tx) error {
		b := tx.Bucket(firewallMetaBucket)
		v := bytes.Clone(b.Get(firewallLeaseKey))
		v[len(v)-3] ^= 1
		return b.Put(firewallLeaseKey, v)
	})
	if ck, err := openTestJournal(t, dir).ReadLeaseCheckpoint(); !errors.Is(err, firewall.ErrStateCorrupt) || ck != nil {
		t.Fatalf("damaged clock = %+v, %v", ck, err)
	}
}

func hookBoltUpdate(t *testing.T, hook func(*bolt.DB, func(*bolt.Tx) error) error) {
	t.Helper()
	previous := boltUpdate
	t.Cleanup(func() { boltUpdate = previous })
	boltUpdate = hook
}

func TestUncertainCommit(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	next := statetest.Sample()
	next.Allowed[0].Reason = "already on disk"
	injected := errors.New("final sync failed")
	hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		if err := b.Update(fn); err != nil {
			return err
		}
		return injected
	})
	rev, err := d.ReplaceFirewallState(1, next)
	if rev != 0 || !errors.Is(err, injected) || !errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("replace = %d, %v", rev, err)
	}
	// What is on disk decides, not what was held in memory.
	if got, rev, err := d.ReadFirewallState(); err != nil || rev != 2 || !reflect.DeepEqual(got, next) {
		t.Fatalf("read = %+v, %d, %v", got, rev, err)
	}
}

func TestFailedCommitKeepsTheRows(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("commit refused")
	hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		return b.Update(func(tx *bolt.Tx) error {
			if err := fn(tx); err != nil {
				return err
			}
			return injected
		})
	})
	if rev, err := d.ReplaceFirewallState(1, firewall.FirewallState{}); rev != 0 || !errors.Is(err, injected) {
		t.Fatalf("replace = %d, %v", rev, err)
	}
	if got, rev, err := d.ReadFirewallState(); err != nil || rev != 1 || !reflect.DeepEqual(got, statetest.Sample()) {
		t.Fatalf("read = %+v, %d, %v", got, rev, err)
	}
}

func TestPanicDuringReplaceReleasesTheStore(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	next := statetest.Sample()
	next.Blocked = next.Blocked[:1]
	for _, committed := range []bool{false, true} {
		func() {
			defer func() { _ = recover() }()
			hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
				if committed {
					_ = b.Update(fn)
				}
				panic("stopped here")
			})
			_, _ = d.ReplaceFirewallState(1, next)
		}()
		want, rev := statetest.Sample(), uint64(1)
		if committed {
			want, rev = next, 2
		}
		if got, at, err := d.ReadFirewallState(); err != nil || at != rev || !reflect.DeepEqual(got, want) {
			t.Fatalf("committed %v: read = %+v, %d, %v", committed, got, at, err)
		}
	}
}

func TestClosedFirewallDBAnswersNothing(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	wantUnusableRows(t, d, boltErrors.ErrDatabaseNotOpen)
	if _, err := d.ReadLeaseCheckpoint(); !errors.Is(err, boltErrors.ErrDatabaseNotOpen) {
		t.Fatalf("clock = %v", err)
	}
}

func TestStoreIDStaysWithTheRows(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if id := d.StoreID(); id != "" {
		t.Fatalf("a store without rows is %q", id)
	}
	if _, err := d.ReplaceFirewallState(0, firewall.FirewallState{}); err != nil {
		t.Fatal(err)
	}
	id := d.StoreID()
	if len(id) < 20 || strings.TrimSpace(id) != id {
		t.Fatalf("store ID %q", id)
	}
	if _, err := d.ReplaceFirewallState(1, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	if got := reopenTestJournal(t, d, dir).StoreID(); got != id {
		t.Fatalf("store ID changed from %q to %q", id, got)
	}
	other := openTestJournal(t, t.TempDir())
	if _, err := other.ReplaceFirewallState(0, firewall.FirewallState{}); err != nil {
		t.Fatal(err)
	}
	if other.StoreID() == id {
		t.Fatal("two stores share an ID")
	}
}

// The journal and the rows share the file; neither may disturb the other.
func TestRowsAndJournalShareTheFile(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if err := d.BeginFirewallAction(journalRecord("act_one", time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	d = reopenTestJournal(t, d, dir)
	if open, err := d.OpenFirewallActions(); err != nil || len(open) != 1 {
		t.Fatalf("open actions = %v, %v", open, err)
	}
	if got, _, err := d.ReadFirewallState(); err != nil || !reflect.DeepEqual(got, statetest.Sample()) {
		t.Fatalf("read = %+v, %v", got, err)
	}
}
