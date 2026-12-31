package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

func always(int64, int64) bool { return true }

func TestCompactFirewallRefusesLogicalDamage(t *testing.T) {
	for _, kind := range []string{"damaged row", "damaged clock"} {
		h := newSettleHost(t, kind)
		h.putState(t, "same revision")
		before := filesOf(t, h.dir)
		if _, _, _, err := CompactFirewall(h.path, false, always); !errors.Is(err, firewall.ErrStateCorrupt) {
			t.Errorf("%s: %v", kind, err)
		}
		if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
			t.Errorf("replaced a database with a %s", kind)
		}
	}
}

func TestCompactFirewallKeepsPreviewWhenHeld(t *testing.T) {
	h, db := newResetHost(t)
	defer func() { _ = db.Close() }()
	h.write(t, firewallCompactName, []byte("prior preview"), nil)
	before := filesOf(t, h.dir)
	if _, _, _, err := CompactFirewall(h.path, false, always); err == nil {
		t.Fatal("compacted a live file")
	}
	if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
		t.Error("changed files before acquiring the lock")
	}
}

func TestCompactFirewallPinsTheOpenedDirectory(t *testing.T) {
	h, db := newResetHost(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	other := newSettleHost(t, "absent")
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(h.path, alias); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := CompactFirewall(alias, false, func(int64, int64) bool {
		if err := errors.Join(os.Remove(alias), os.Symlink(other.path, alias)); err != nil {
			t.Fatal(err)
		}
		return true
	})
	if err != nil {
		t.Errorf("pinned compaction: %v", err)
	}
	if got := filesOf(t, other.dir); len(got) != 0 {
		t.Errorf("wrote to another state directory: %d files", len(got))
	}
	h.wantReset(t, resetRows(0), resetClock(0))
}

func TestCompactFirewallSettlesOnlyWhenReplaced(t *testing.T) {
	h, db := newResetHost(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	edited := resetRows(0, "192.0.2.58")
	data, err := json.Marshal(edited)
	h.write(t, firewallStateCopy, data, err)
	before := filesOf(t, h.dir)
	if _, _, _, err = CompactFirewall(h.path, true, always); err != nil {
		t.Fatal(err)
	}
	now := filesOf(t, h.dir)
	delete(now, firewallCompactName)
	if !reflect.DeepEqual(now, before) {
		t.Fatal("preview changed the live database or copies")
	}
	if _, _, _, err = CompactFirewall(h.path, false, always); err != nil {
		t.Fatal(err)
	}
	files, err := h.files(t)
	if err != nil || files.stateStamp == nil || !reflect.DeepEqual(files.state, edited) {
		t.Errorf("the edited file was not settled: %v", err)
	}
	if got := h.wantReset(t, edited, resetClock(0)); got.Imported {
		t.Fatalf("the compacted database still had the older rows: %+v", got)
	}
}

func TestCompactFirewallRefusesUnresolvedReset(t *testing.T) {
	h, db := newResetHost(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	h.olderMarker(t)
	before := filesOf(t, h.dir)
	if _, _, _, err := CompactFirewall(h.path, false, always); err == nil {
		t.Error("compacted before the reset could be resolved")
	}
	if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
		t.Fatal("changed the database with an unresolved clock reset")
	}
}

// Rows that came and went leave free pages. Only those go.
func TestCompactFirewall(t *testing.T) {
	dir := t.TempDir()
	d, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.BeginFirewallAction(journalRecord("pending", time.Now())); err != nil {
		t.Fatal(err)
	}
	var many firewall.FirewallState
	for i := range 20000 {
		many.Blocked = append(many.Blocked, firewall.BlockedEntry{IP: fmt.Sprintf("2001:db8::%x", i+1), Reason: "a reason of the usual length"})
	}
	_, revision, err := d.ReadFirewallState()
	if err != nil {
		t.Fatal(err)
	}
	if revision, err = d.ReplaceFirewallState(revision, many); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReplaceFirewallState(revision, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	clock := firewall.LeaseCheckpoint{Lease: time.Now().UTC(), BootID: "boot"}
	if err = d.SaveLeaseCheckpoint(clock); err != nil {
		t.Fatal(err)
	}
	id := d.StoreID()
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, FirewallJournalPath)
	before, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}

	size, free := int64(0), int64(0)
	if _, _, path, dueErr := CompactFirewall(dir, false, func(s, f int64) bool { size, free = s, f; return false }); dueErr != nil || path != "" {
		t.Fatalf("not due: %q, %v", path, dueErr)
	}
	if size != int64(len(before)) || free < size/2 {
		t.Fatalf("size %d, free %d of a %d-byte file", size, free, len(before))
	}
	src, dst, preview, err := CompactFirewall(dir, true, always)
	if err != nil || dst >= src/2 {
		t.Fatalf("preview %d -> %d, %v", src, dst, err)
	}
	if now, readErr := os.ReadFile(live); readErr != nil || string(now) != string(before) {
		t.Fatalf("a preview changed the live file: %v", readErr)
	}
	if !IsStateDBLeftover("state/firewall/" + filepath.Base(preview)) {
		t.Fatal("an archive would include the preview")
	}
	if _, dst, path, compactErr := CompactFirewall(dir, false, always); compactErr != nil || path != live || dst >= src/2 {
		t.Fatalf("compacted %q to %d, %v", path, dst, compactErr)
	}
	if info, statErr := os.Stat(live); statErr != nil || info.Mode().Perm() != 0o600 || info.Size() >= src/2 {
		t.Fatalf("live file %v, %v", info, statErr)
	}
	if _, err = os.Stat(preview); !os.IsNotExist(err) {
		t.Fatalf("left the preview: %v", err)
	}

	d, settled, err := OpenFirewall(dir, noMark)
	if err != nil || settled.Imported || len(settled.SetAside) != 0 || d.StoreID() != id {
		t.Fatalf("start = %+v, %v", settled, err)
	}
	defer func() { _ = d.Close() }()
	assertFirewallSnapshot(t, d, statetest.Sample(), revision+1)
	if got, readErr := d.ReadLeaseCheckpoint(); readErr != nil || got == nil || *got != clock {
		t.Fatalf("clock = %+v, %v", got, readErr)
	}
	if rec, readErr := d.FirewallActionRecord("pending"); readErr != nil || rec.Phase != firewall.JournalPlanned {
		t.Fatalf("history = %+v, %v", rec, readErr)
	}
}

func TestCompactFirewallLeavesOthersAlone(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "state")
	if _, _, path, err := CompactFirewall(missing, false, always); err != nil || path != "" {
		t.Fatalf("missing: %q, %v", path, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("created the state directory: %v", err)
	}
	damaged := t.TempDir()
	putTree(t, damaged, map[string]string{FirewallJournalPath: "not a database"})
	if _, _, _, err := CompactFirewall(damaged, false, always); err == nil {
		t.Fatal("compacted a damaged file")
	}
	if got := treeText(t, damaged); len(got) != 1 || got[FirewallJournalPath] != "not a database" {
		t.Fatalf("left %v", got)
	}
	held := t.TempDir()
	d, _, err := OpenFirewall(held, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, _, _, err = CompactFirewall(held, false, always); err == nil {
		t.Fatal("compacted a database a daemon has open")
	} else if errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestCompactionRefusesAReplacedSource(t *testing.T) {
	for name, compact := range map[string]func(string, bool, func(int64, int64) bool) (int64, int64, string, error){
		"csm.db": CompactState, FirewallJournalPath: CompactFirewall,
	} {
		dir, other := settledHost(t, "before"), settledHost(t, "after")
		dst := filepath.Join(dir, name)
		var before map[string]string
		_, _, _, err := compact(dir, false, func(int64, int64) bool {
			if err := os.Rename(filepath.Join(other, name), dst); err != nil {
				t.Fatal(err)
			}
			before = treeText(t, dir)
			return true
		})
		if err == nil || before == nil || !reflect.DeepEqual(before, treeText(t, dir)) {
			t.Errorf("%s: compacted after the live database changed: %v", name, err)
		}
	}
}

func TestCompactionAfterAnInterruptedFirstSwap(t *testing.T) {
	dir := settledHost(t, "before")
	db := openStateLedger(t, dir)
	if err := errors.Join(db.SetMetaString("origin", "before"), db.Close()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := CompactState(dir, false, always); err != nil {
		t.Fatal(err)
	}
	putTree(t, dir, map[string]string{FirewallJournalPath + ".compact.tmp": "unfinished"})
	if _, _, _, err := CompactFirewall(dir, false, always); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FirewallJournalPath+".compact.tmp")); !os.IsNotExist(err) {
		t.Fatalf("unfinished compacted database remained: %v", err)
	}
	wantHost(t, dir, "before", "before")
	if got, err := openStateLedger(t, dir).ReadMetaString("origin"); err != nil || got != "before" {
		t.Fatalf("ledger after the second swap = %q, %v", got, err)
	}
}

func TestCompactionFullDiskAndReplacedTemp(t *testing.T) {
	original := compactPages
	t.Cleanup(func() { compactPages = original })
	for name, compact := range map[string]func(string, bool, func(int64, int64) bool) (int64, int64, string, error){
		"csm.db": CompactState, FirewallJournalPath: CompactFirewall,
	} {
		dir := settledHost(t, "before")
		live := filepath.Join(dir, name)
		before := treeText(t, dir)
		compactPages = func(dst, src *bolt.DB, limit int64) error {
			return syscall.ENOSPC
		}
		if _, _, _, err := compact(dir, false, always); !errors.Is(err, syscall.ENOSPC) || !reflect.DeepEqual(before, treeText(t, dir)) {
			t.Errorf("%s: full disk changed files or was not reported: %v", name, err)
		}
		compactPages = func(dst, src *bolt.DB, limit int64) error {
			if err := original(dst, src, limit); err != nil {
				return err
			}
			if err := os.Remove(live + ".compact.tmp"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(live+".compact.tmp", []byte("different file"), 0600); err != nil {
				t.Fatal(err)
			}
			return nil
		}
		if _, _, _, err := compact(dir, false, always); err == nil {
			t.Errorf("%s: installed a different file from the one checked", name)
		}
		if data, err := os.ReadFile(live); err != nil || string(data) != before[name] {
			t.Errorf("%s changed after refusing a swap: %v", name, err)
		}
		if data, err := os.ReadFile(live + ".compact.tmp"); err != nil || string(data) != "different file" {
			t.Errorf("%s: removed another file in cleanup: %v", name, err)
		}
	}
}

func TestOfflineMaintenancePreservesPendingDamage(t *testing.T) {
	for _, database := range []string{"no rows", "rows"} {
		for _, action := range []string{"compact", "downgrade", "check"} {
			t.Run(database+"/"+action, func(t *testing.T) {
				h := newSettleHost(t, database)
				h.putState(t, "unreadable")
				// Stop just after the bad file moved, before any database
				// record could identify the pending finding.
				sync := syncFirewallAside
				syncFirewallAside = func(*safepath.Dir) error { return syscall.EIO }
				t.Cleanup(func() { syncFirewallAside = sync })
				_, pending, err := OpenFirewall(h.path, noMark)
				syncFirewallAside = sync
				if !errors.Is(err, firewall.ErrStateNotKeptAside) || len(pending.SetAside) != 1 {
					t.Fatalf("no pending damage: %+v, %v", pending, err)
				}
				before := filesOf(t, h.dir)
				switch action {
				case "compact":
					_, _, _, err = CompactFirewall(h.path, false, always)
				case "downgrade":
					_, err = PrepareFirewallDowngrade(h.path)
				case "check":
					err = CheckFirewall(h.path)
				}
				if !errors.Is(err, firewall.ErrStateCorrupt) || !reflect.DeepEqual(before, filesOf(t, h.dir)) {
					t.Errorf("offline command consumed the pending finding: %v", err)
				}
				j, settled, err := OpenFirewall(h.path, noMark)
				if err != nil {
					t.Fatal(err)
				}
				if err = j.Close(); err != nil || len(settled.SetAside) != 1 || settled.StartedEmpty != (database == "no rows") {
					t.Errorf("lost damage report: %+v, %v", settled, err)
				}
			})
		}
	}
}

// Every start asks whether csm.db is due. The answer must not cost a read of
// the whole file: it can be gigabytes on a slow disk. A damaged page away
// from the free list shows whether the rest was read.
func TestCompactStateReadsTheWholeFileOnlyWhenDue(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	var root int64
	if err = db.bolt.View(func(tx *bolt.Tx) error {
		root = int64(tx.Cursor().Bucket().Root()) * int64(db.bolt.Info().PageSize)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantSize, sizeErr := db.Size()
	wantFree, freeErr := db.FreeBytes()
	if err = errors.Join(sizeErr, freeErr, db.Close()); err != nil {
		t.Fatal(err)
	}
	var size, free int64
	if _, _, _, err = CompactState(dir, false, func(s, f int64) bool { size, free = s, f; return false }); err != nil {
		t.Fatal(err)
	}
	if size != wantSize || free != wantFree || free == 0 {
		t.Fatalf("asked with size %d and free %d, bbolt says %d and %d", size, free, wantSize, wantFree)
	}
	corruptPageAt(t, filepath.Join(dir, "csm.db"), root)
	if _, _, path, err := CompactState(dir, false, func(int64, int64) bool { return false }); err != nil || path != "" {
		t.Fatalf("read past the free list: %q, %v", path, err)
	}
	if _, _, path, err := CompactState(dir, false, func(int64, int64) bool { return true }); err == nil {
		t.Fatalf("compacted a damaged database to %q", path)
	}
}

func TestCompactStateLeavesDamagedSourceAndPreviewAlone(t *testing.T) {
	for _, tc := range []struct {
		name       string
		noFreelist bool
		damage     func(*testing.T, string)
	}{
		{"newest metadata", false, func(t *testing.T, path string) {
			// The first update committed all the rows in transaction 2.
			// Falling back to transaction 1 would publish an empty database.
			corruptPageAt(t, path, 0)
		}},
		{"second metadata page", false, func(t *testing.T, path string) {
			corruptPageAt(t, path, int64(os.Getpagesize()))
		}},
		{"metadata page header", false, func(t *testing.T, path string) {
			// The page type is outside the metadata checksum.
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			clear(data[8:10])
			if err = os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"broken free list", false, corruptLastPage},
		{"broken tree with leaked pages", false, func(t *testing.T, path string) {
			leakFreePages(t, path)
			corruptNestedPage(t, path)
		}},
		{"nested page without a free list", true, corruptNestedPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "csm.db")
			writeSnapshot(t, path, tc.noFreelist)
			tc.damage(t, path)
			putTree(t, dir, map[string]string{"csm.db.compact.tmp": "prior preview"})
			before := treeOf(t, dir)
			for _, preview := range []bool{true, false} {
				_, _, result, err := CompactState(dir, preview, always)
				if err == nil || result != "" || !sameTree(before, treeOf(t, dir)) {
					t.Fatalf("preview %t: compacted damaged state to %q, error %v", preview, result, err)
				}
			}
		})
	}
}

func TestCompactStateWithoutSavedFreeList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.db")
	writeSnapshot(t, path, true)
	before := treeOf(t, dir)
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, PreLoadFreelist: true})
	if err != nil {
		t.Fatal(err)
	}
	want := int64(db.Info().PageSize) * int64(db.Stats().FreePageN)
	if err = db.Close(); err != nil || want <= 0 {
		t.Fatalf("expected free pages: %d bytes, %v", want, err)
	}
	var free int64
	_, _, result, err := CompactState(dir, false, func(_, f int64) bool {
		free = f
		return false
	})
	if err != nil || result != "" || free != want || !sameTree(before, treeOf(t, dir)) {
		t.Fatalf("not due: got %d free bytes, want %d, output %q, error %v", free, want, result, err)
	}
	if _, _, result, err = CompactState(dir, false, always); err != nil || result != path {
		t.Fatalf("due: output %q, error %v", result, err)
	}
	if err = verifySnapshot(path); err != nil {
		t.Fatal(err)
	}
}

// Leaked pages only waste space, and compaction is what gives it back.
func TestCompactStateReclaimsLeakedPages(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.db")
	writeSnapshot(t, path, false)
	rows := func() map[string]string {
		db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		out := map[string]string{}
		var walk func(string, *bolt.Bucket) error
		walk = func(at string, b *bolt.Bucket) error {
			return b.ForEach(func(k, v []byte) error {
				name := at + "/" + string(k)
				if v == nil {
					return walk(name, b.Bucket(k))
				}
				out[name] = string(v)
				return nil
			})
		}
		if err = db.View(func(tx *bolt.Tx) error {
			return tx.ForEach(func(name []byte, b *bolt.Bucket) error { return walk(string(name), b) })
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	want := rows()
	leakFreePages(t, path)
	src, dst, result, err := CompactState(dir, false, always)
	if err != nil || result != path || dst >= src {
		t.Fatalf("compacted %d to %d bytes at %q, error %v", src, dst, result, err)
	}
	if err = verifySnapshot(path); err != nil {
		t.Fatal(err)
	}
	if got := rows(); len(want) == 0 || !maps.Equal(got, want) {
		t.Fatalf("compaction kept %d of %d rows", len(got), len(want))
	}
}
