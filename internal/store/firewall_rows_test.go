package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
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
			s.Blocked[5].BlockedAt = s.Blocked[5].BlockedAt.In(time.FixedZone("other", 0))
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

func TestComparingStoredTimesDoesNotAllocatePerRow(t *testing.T) {
	const n = 1024
	saved, want := manyBlocks(n), manyBlocks(n)
	zone := time.FixedZone("other", 0)
	for i := range want.Blocked {
		want.Blocked[i].BlockedAt = want.Blocked[i].BlockedAt.In(zone)
	}
	allocs := testing.AllocsPerRun(3, func() {
		for i := range want.Blocked {
			if !sameStoredRow(&saved.Blocked[i], &want.Blocked[i]) {
				t.Fatal("equal timestamps compared different")
			}
		}
	})
	if allocs >= n {
		t.Fatalf("comparing %d unchanged rows allocated %.0f times", n, allocs)
	}
}

func TestRemovedDuplicatesKeepTheOtherRowKeys(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	before := firewall.FirewallState{Blocked: []firewall.BlockedEntry{
		{IP: "192.0.2.1", Reason: "first"},
		{IP: "192.0.2.1", Reason: "second"},
		{IP: "192.0.2.1", Reason: "second"},
		{IP: "192.0.2.2"},
		{Reason: "no address"},
		{Reason: "no address either"},
	}}
	if _, err := d.ReplaceFirewallState(0, before); err != nil {
		t.Fatal(err)
	}
	after := firewall.FirewallState{Blocked: []firewall.BlockedEntry{
		before.Blocked[1], before.Blocked[2], before.Blocked[3], before.Blocked[5], {IP: "192.0.2.3"},
	}}
	if _, err := d.ReplaceFirewallState(1, after); err != nil {
		t.Fatal(err)
	}
	rows, err := loadFirewallRows(d.db)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rows.state, after) || !slices.Equal(rows.keys[0], []uint64{2, 3, 4, 6, 7}) {
		t.Fatalf("surviving rows changed, keys %v", rows.keys[0])
	}
}

func TestRemovingAndEditingDuplicatesKeepsUnchangedRows(t *testing.T) {
	const n = 1024
	for _, c := range []struct{ edit, end int }{{0, n}, {n / 2, n}, {n - 2, n}, {n / 2, n - 1}} {
		t.Run(fmt.Sprintf("edit_%d_end_%d", c.edit, c.end), func(t *testing.T) {
			d := openTestJournal(t, t.TempDir())
			before := manyBlocks(n)
			for i := range before.Blocked {
				before.Blocked[i].IP = "192.0.2.1"
				before.Blocked[i].Reason = fmt.Sprint(i)
			}
			if _, err := d.ReplaceFirewallState(0, before); err != nil {
				t.Fatal(err)
			}
			after := firewall.FirewallState{Blocked: slices.Clone(before.Blocked[1:c.end])}
			after.Blocked[c.edit].Reason = "changed"
			puts, deletes := 0, 0
			firewallRowWritten = func(deleted bool) {
				if deleted {
					deletes++
				} else {
					puts++
				}
			}
			_, err := d.ReplaceFirewallState(1, after)
			firewallRowWritten = nil
			if err != nil || puts != 1 || deletes != n-len(after.Blocked) {
				t.Fatalf("wrote %d, deleted %d, %v", puts, deletes, err)
			}
			rows, err := loadFirewallRows(d.db)
			if err != nil || !reflect.DeepEqual(rows.state, after) {
				t.Fatalf("wrong rows after editing duplicate %d: %v", c.edit, err)
			}
			for i, key := range rows.keys[0] {
				if i != c.edit && key != uint64(i+2) {
					t.Fatalf("row %d moved to key %d", i, key)
				}
			}
		})
	}
}

func TestPortIdentityKeepsTheFieldsSeparate(t *testing.T) {
	// Legacy fields are arbitrary strings. These two triples have the
	// same text when joined with a colon and slash.
	d := openTestJournal(t, t.TempDir())
	before := firewall.FirewallState{PortAllowed: []firewall.PortAllowEntry{{Port: 443, Proto: "tcp:53/udp"}}}
	after := firewall.FirewallState{PortAllowed: []firewall.PortAllowEntry{{IP: ":443/tcp", Port: 53, Proto: "udp"}}}
	if _, err := d.ReplaceFirewallState(0, before); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReplaceFirewallState(1, after); err != nil {
		t.Fatal(err)
	}
	rows, err := loadFirewallRows(d.db)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rows.state, after) || !slices.Equal(rows.keys[3], []uint64{2}) {
		t.Fatalf("different port identity reused keys %v", rows.keys[3])
	}
}

func TestChangedTimeOffsetIsStored(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	state := statetest.Sample()
	if _, err := d.ReplaceFirewallState(0, state); err != nil {
		t.Fatal(err)
	}
	const offset = 5*3600 + 30*60
	at := state.Blocked[0].BlockedAt.In(time.FixedZone("other", offset))
	state.Blocked[0].BlockedAt = at
	if _, err := d.ReplaceFirewallState(1, state); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, rev, err := d.ReadFirewallState()
		if err != nil || rev != 2 || len(got.Blocked) != len(state.Blocked) {
			t.Fatalf("read at %d: %v", rev, err)
		}
		saved := got.Blocked[0].BlockedAt
		if _, zone := saved.Zone(); zone != offset || !saved.Equal(at) {
			t.Fatalf("saved time %v, want %v", saved, at)
		}
		d = reopenTestJournal(t, d, dir)
	}
}

func TestFirewallRevisionDoesNotLoadRows(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	d = reopenTestJournal(t, d, dir)
	if rev, err := d.FirewallRevision(); rev != 1 || err != nil {
		t.Fatalf("revision = %d, %v", rev, err)
	}
	if d.rows.Load() != nil {
		t.Fatal("reading the revision decoded the saved lists")
	}
	assertFirewallSnapshot(t, d, statetest.Sample(), 1)
}

func TestFirewallCacheMatchesReadback(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	for i, state := range []firewall.FirewallState{
		{},
		{Allowed: []firewall.AllowedEntry{}},
		statetest.Sample(),
		{Blocked: []firewall.BlockedEntry{}},
	} {
		if _, err := d.ReplaceFirewallState(uint64(i), state); err != nil {
			t.Fatal(err)
		}
		rows, err := loadFirewallRows(d.db)
		if err != nil || !reflect.DeepEqual(d.rows.Load(), rows) {
			t.Fatalf("cached rows or keys differ from disk at revision %d: %v", i+1, err)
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
		"wrong collection": func(tx *bolt.Tx, n []byte) error {
			other := firewallRowBuckets[0]
			if bytes.Equal(other, n) {
				other = firewallRowBuckets[2]
			}
			// Each collection starts at the same sequence, so even the
			// checksum matches when a value comes from the wrong list.
			_, v := tx.Bucket(other).Cursor().First()
			return putFirst(tx.Bucket(n), bytes.Clone(v))
		},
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
	damages["zero sequence"] = func(tx *bolt.Tx, n []byte) error {
		b := tx.Bucket(n)
		k, v := b.Cursor().First()
		rekeyed := rowValue(rowKey(0), v[32:])
		return errors.Join(b.Delete(bytes.Clone(k)), b.Put(rowKey(0), rekeyed))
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
		"changed key": func(m map[string]any) {
			m["Store"] = m["store"]
			delete(m, "store")
		},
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

func changeRowMeta(tx *bolt.Tx, change func(*firewallMeta)) error {
	meta, err := readFirewallMeta(tx)
	if err != nil {
		return err
	}
	change(&meta)
	if meta.SHA256, err = meta.sum(); err != nil {
		return err
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, raw)
}

func TestInconsistentListMetadataIsRefused(t *testing.T) {
	for name, change := range map[string]func(*firewallMeta){
		"nil with rows": func(m *firewallMeta) { m.Lists[0].Nil = true },
		"zero next":     func(m *firewallMeta) { m.Lists[1].Next = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			d := openTestJournal(t, dir)
			if _, err := d.ReplaceFirewallState(0, manyBlocks(1)); err != nil {
				t.Fatal(err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			damageFirewallDB(t, dir, func(tx *bolt.Tx) error { return changeRowMeta(tx, change) })
			wantUnusableRows(t, openTestJournal(t, dir), firewall.ErrStateCorrupt)
		})
	}
}

func TestFirewallCountersCannotWrap(t *testing.T) {
	for _, counter := range []string{"revision", "sequence"} {
		t.Run(counter, func(t *testing.T) {
			dir := t.TempDir()
			d := openTestJournal(t, dir)
			if _, err := d.ReplaceFirewallState(0, manyBlocks(1)); err != nil {
				t.Fatal(err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			revision := uint64(1)
			damageFirewallDB(t, dir, func(tx *bolt.Tx) error {
				return changeRowMeta(tx, func(m *firewallMeta) {
					if counter == "revision" {
						revision, m.Revision = math.MaxUint64, math.MaxUint64
					} else {
						m.Lists[0].Next = math.MaxUint64
					}
				})
			})
			d = openTestJournal(t, dir)
			rev, err := d.ReplaceFirewallState(revision, manyBlocks(2))
			if err == nil || rev != 0 || errors.Is(err, firewall.ErrStateCommitUncertain) {
				t.Fatalf("replace with exhausted %s = %d, %v", counter, rev, err)
			}
			if counter == "revision" && !errors.Is(err, firewall.ErrStateConflict) {
				t.Fatalf("revision exhaustion: %v", err)
			}
			assertFirewallSnapshot(t, d, manyBlocks(1), revision)
			assertFirewallSnapshot(t, reopenTestJournal(t, d, dir), manyBlocks(1), revision)
		})
	}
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
	d = reopenTestJournal(t, d, dir)
	// Only the version belongs to every format.
	if err := d.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, []byte(`{"version":2,"revision":"other","collections":{}}`))
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FirewallJournalName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wantUnusableRows(t, d, firewall.ErrStateUnsupported)
	if err = d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Now(), BootID: "boot"}); !errors.Is(err, firewall.ErrStateUnsupported) {
		t.Fatalf("clock saved over a newer format: %v", err)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	wantUnsupportedFirewallDB(t, dir)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a newer database was changed, %v", err)
	}
}

func wantUnsupportedFirewallDB(t *testing.T, dir string) {
	t.Helper()
	db, aside, err := OpenFirewallDB(dir)
	if db != nil {
		_ = db.Close()
	}
	if db != nil || aside != "" || !errors.Is(err, firewall.ErrStateUnsupported) {
		t.Fatalf("open newer layout: db %v, aside %q, err %v", db != nil, aside, err)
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

func TestDamagedClockKeyIsNotAnAbsentClock(t *testing.T) {
	for _, damage := range []string{"renamed", "nested"} {
		t.Run(damage, func(t *testing.T) {
			dir := t.TempDir()
			d := openTestJournal(t, dir)
			if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
				t.Fatal(err)
			}
			if err := d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}); err != nil {
				t.Fatal(err)
			}
			if err := d.db.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket(firewallMetaBucket)
				v := bytes.Clone(b.Get(firewallLeaseKey))
				if err := b.Delete(firewallLeaseKey); err != nil {
					return err
				}
				if damage == "renamed" {
					return b.Put([]byte("leasg"), v)
				}
				_, err := b.CreateBucket(firewallLeaseKey)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if ck, err := d.ReadLeaseCheckpoint(); ck != nil || !errors.Is(err, firewall.ErrStateCorrupt) {
				t.Fatalf("damaged clock key: %+v, %v", ck, err)
			}
			assertFirewallSnapshot(t, reopenTestJournal(t, d, dir), statetest.Sample(), 1)
		})
	}
}

func TestFirewallClockSurvivesDamagedRowMetadata(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	want := firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}
	if err := d.SaveLeaseCheckpoint(want); err != nil {
		t.Fatal(err)
	}
	if err := d.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(firewallMetaBucket).Put(firewallMetaKey, []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if i == 1 {
			want.Lease = want.Lease.Add(time.Second)
			if err := d.SaveLeaseCheckpoint(want); err != nil {
				t.Fatal(err)
			}
		}
		d = reopenTestJournal(t, d, dir)
		wantUnusableRows(t, d, firewall.ErrStateCorrupt)
		if got, err := d.ReadLeaseCheckpoint(); err != nil || got == nil || *got != want {
			t.Fatalf("independent clock = %+v, %v", got, err)
		}
	}
}

func TestInvalidFirewallClockIsRefused(t *testing.T) {
	good := firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot", SinceBoot: time.Second}
	for name, damage := range map[string]func(*firewall.LeaseCheckpoint){
		"missing lease": func(ck *firewall.LeaseCheckpoint) { ck.Lease = time.Time{} },
		"missing boot":  func(ck *firewall.LeaseCheckpoint) { ck.BootID = "" },
		"negative age":  func(ck *firewall.LeaseCheckpoint) { ck.SinceBoot = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			d := openTestJournal(t, t.TempDir())
			if err := d.SaveLeaseCheckpoint(good); err != nil {
				t.Fatal(err)
			}
			bad := good
			damage(&bad)
			if err := d.SaveLeaseCheckpoint(bad); err == nil || errors.Is(err, firewall.ErrStateCommitUncertain) {
				t.Errorf("invalid clock write: %v", err)
			}
			if ck, err := d.ReadLeaseCheckpoint(); err != nil || ck == nil || *ck != good {
				t.Errorf("valid checkpoint lost: %+v, %v", ck, err)
			}
			content, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if err = d.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(firewallMetaBucket).Put(firewallLeaseKey, rowValue(firewallLeaseKey, content))
			}); err != nil {
				t.Fatal(err)
			}
			if ck, err := d.ReadLeaseCheckpoint(); !errors.Is(err, firewall.ErrStateCorrupt) || ck != nil {
				t.Fatalf("read invalid checkpoint: %+v, %v", ck, err)
			}
		})
	}
}

func TestUncertainClockCommit(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	ck := firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}
	injected := errors.New("final clock sync failed")
	hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		if err := b.Update(fn); err != nil {
			return err
		}
		return injected
	})
	if err := d.SaveLeaseCheckpoint(ck); !errors.Is(err, injected) || !errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("clock save = %v", err)
	}
	d = reopenTestJournal(t, d, dir)
	if got, err := d.ReadLeaseCheckpoint(); err != nil || got == nil || *got != ck {
		t.Fatalf("committed clock: %+v, %v", got, err)
	}
	assertFirewallSnapshot(t, d, statetest.Sample(), 1)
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
		if rows := d.rows.Load(); rows != nil {
			t.Errorf("cache served revision %d while commit was unconfirmed", rows.meta.Revision)
		}
		return injected
	})
	rev, err := d.ReplaceFirewallState(1, next)
	if rev != 0 || !errors.Is(err, injected) || !errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("replace = %d, %v", rev, err)
	}
	// What is on disk decides, not what was held in memory.
	if rev, err = d.FirewallRevision(); rev != 2 || err != nil {
		t.Fatalf("revision after lost acknowledgement = %d, %v", rev, err)
	}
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

func TestFirewallRowsAfterStorageRefusesCommit(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	next := statetest.Sample()
	next.PortAllowed[1].Reason = strings.Repeat("x", 1<<20)
	d.db.MaxSize = 1
	rev, err := d.ReplaceFirewallState(1, next)
	d.db.MaxSize = 0
	if rev != 0 || !errors.Is(err, boltErrors.ErrMaxSizeReached) || !errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("commit at size limit = %d, %v", rev, err)
	}
	assertFirewallSnapshot(t, d, statetest.Sample(), 1)
	if rev, err = d.ReplaceFirewallState(2, next); rev != 0 || !errors.Is(err, firewall.ErrStateConflict) {
		t.Fatalf("write based on uncommitted revision = %d, %v", rev, err)
	}
	if rev, err = d.ReplaceFirewallState(1, manyBlocks(1)); err != nil || rev != 2 {
		t.Fatalf("next commit = %d, %v", rev, err)
	}
	assertFirewallSnapshot(t, reopenTestJournal(t, d, dir), manyBlocks(1), 2)
}

func TestFirewallReplaceRechecksTheCommittedRevision(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	// Advance the persisted revision between reading the cache and acquiring
	// the write transaction. A stale diff cannot be applied to another base.
	hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		if err := b.Update(func(tx *bolt.Tx) error {
			return changeRowMeta(tx, func(m *firewallMeta) { m.Revision++ })
		}); err != nil {
			return err
		}
		return b.Update(fn)
	})
	rev, err := d.ReplaceFirewallState(1, manyBlocks(2))
	if rev != 0 || !errors.Is(err, firewall.ErrStateConflict) || errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("stale replace = %d, %v", rev, err)
	}
	assertFirewallSnapshot(t, d, statetest.Sample(), 2)
	assertFirewallSnapshot(t, reopenTestJournal(t, d, dir), statetest.Sample(), 2)
}

func TestFirewallReplaceCannotRecreateAMissingList(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	if err := d.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(firewallRowBuckets[3]) }); err != nil {
		t.Fatal(err)
	}
	next := statetest.Sample()
	next.Blocked[0].Reason = "changed"
	rev, err := d.ReplaceFirewallState(1, next)
	if rev != 0 || !errors.Is(err, firewall.ErrStateCorrupt) || errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("replace with missing list = %d, %v", rev, err)
	}
	wantUnusableRows(t, d, firewall.ErrStateCorrupt)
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
			const stopped = "interrupted commit"
			defer func() {
				if got := recover(); got != stopped {
					t.Fatalf("committed %v: panic = %v", committed, got)
				}
			}()
			hookBoltUpdate(t, func(b *bolt.DB, fn func(*bolt.Tx) error) error {
				return b.Update(func(tx *bolt.Tx) error {
					if err := fn(tx); err != nil {
						return err
					}
					if !committed {
						panic(stopped)
					}
					tx.OnCommit(func() { panic(stopped) })
					return nil
				})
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

func TestFirewallReadsDuringReplaceAndClose(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, manyBlocks(1)); err != nil {
		t.Fatal(err)
	}
	d = reopenTestJournal(t, d, dir)
	const readers = 4
	closed := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(readers)
	for range readers {
		done.Go(func() {
			first, initial, readErr := d.ReadFirewallState()
			ready.Done()
			if readErr != nil || initial != 1 || !reflect.DeepEqual(first, manyBlocks(1)) {
				t.Errorf("initial read at %d: %v", initial, readErr)
				return
			}
			for {
				select {
				case <-closed:
					return
				default:
				}
				got, rev, err := d.ReadFirewallState()
				if errors.Is(err, boltErrors.ErrDatabaseNotOpen) {
					if rev != 0 || !reflect.DeepEqual(got, firewall.FirewallState{}) {
						t.Errorf("rows returned after close at %d", rev)
					}
					return
				}
				if err != nil || rev < 1 || rev > 10 || !reflect.DeepEqual(got, manyBlocks(int(rev))) {
					t.Errorf("mixed or missing rows at %d: %v", rev, err)
					return
				}
			}
		})
	}
	ready.Wait()
	for rev := 1; rev < 10; rev++ {
		if _, err := d.ReplaceFirewallState(uint64(rev), manyBlocks(rev+1)); err != nil {
			t.Error(err)
			break
		}
	}
	err := d.Close()
	close(closed)
	done.Wait()
	if err != nil {
		t.Fatal(err)
	}
	wantUnusableRows(t, d, boltErrors.ErrDatabaseNotOpen)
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
