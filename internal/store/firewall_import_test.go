package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

func (h settleHost) putClock(t *testing.T, hour int, stamped bool) {
	t.Helper()
	if stamped {
		data, err := firewall.EncodeLeaseCopy(testClock(hour), h.store, settleRevision)
		h.write(t, firewallLeaseCopy, data, err)
		return
	}
	data, err := json.Marshal(testClock(hour))
	h.write(t, firewallLeaseCopy, data, err)
}

func TestSettleChecksTheRowsEvenAtTheSameRevision(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "same revision")
	h.putClock(t, 5, true)
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if rows, stamp := readStateCopy(t, h.dir); !reflect.DeepEqual(rows, oneBlock("database")) ||
		stamp == nil || stamp.Store != h.store || stamp.Revision != settleRevision {
		t.Fatalf("divergent copy still current: %+v, %+v", rows, stamp)
	}
}

func TestSettleClockBeforeFirstRows(t *testing.T) {
	h := newSettleHost(t, "no rows")
	d := openTestJournal(t, h.dir)
	if err := d.SaveLeaseCheckpoint(testClock(5)); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.putClock(t, 5, true)
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if ck, stamp := readLeaseCopy(t, h.dir); ck != testClock(5) || stamp == nil || stamp.Store != d.StoreID() {
		t.Fatalf("clock before rows = %+v, %+v", ck, stamp)
	}
}

func TestSettleDoesNotImportAStampedClockOverAnAbsentCheckpoint(t *testing.T) {
	for _, clock := range []struct {
		name string
		ck   firewall.LeaseCheckpoint
	}{
		{"stale", testClock(3)},
		{"invalid", firewall.LeaseCheckpoint{BootID: "boot"}},
	} {
		t.Run(clock.name, func(t *testing.T) {
			h := newSettleHost(t, "rows")
			damageFirewallDB(t, h.dir, func(tx *bolt.Tx) error { return tx.Bucket(firewallMetaBucket).Delete(firewallLeaseKey) })
			h.putState(t, "older revision")
			data, err := firewall.EncodeLeaseCopy(clock.ck, h.store, settleRevision)
			h.write(t, firewallLeaseCopy, data, err)
			d, _, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if ck, err := d.ReadLeaseCheckpoint(); err != nil || ck != nil {
				t.Errorf("restored database acquired a clock: %+v, %v", ck, err)
			}
			if _, err := os.Stat(filepath.Join(h.dir, firewallLeaseCopy)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stale clock still visible to older versions: %v", err)
			}
		})
	}
}

func TestSettleReadsBackAClockOnlyImport(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "same revision")
	h.putClock(t, 3, false)
	before := filesOf(t, h.dir)
	hookBoltUpdate(t, func(*bolt.DB, func(*bolt.Tx) error) error { return nil })
	if d, _, err := OpenFirewall(h.path, noMark); d != nil || err == nil {
		t.Fatalf("accepted a lost clock commit: %v, %v", d, err)
	}
	if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
		t.Fatal("lost the older version's clock")
	}
}

// The only unstamped file can become stamped even when the other copy
// failed. Retrying must still finish the import before allowing a change.
func TestSettleRetriesBothCopiesAfterPartialImport(t *testing.T) {
	for _, c := range []struct {
		database, state, blocked, want string
		hour                           int
	}{
		{"rows", "no stamp", firewallLeaseCopy, "file", 5},
		{"rows", "older revision", firewallStateCopy, "database", 3},
		{"damaged row", "same revision", firewallStateCopy, "file", 5},
		{"absent", "missing", firewallStateCopy, "", 0},
	} {
		t.Run(c.database+"/"+c.state, func(t *testing.T) {
			h := newSettleHost(t, c.database)
			h.putState(t, c.state)
			if c.hour == 3 {
				h.putClock(t, 3, false)
			}
			firewallCopyWrite = func(dir *safepath.Dir, name string, data []byte) error {
				if name == c.blocked {
					return syscall.ENOSPC
				}
				return writeFirewallCopy(dir, name, data)
			}
			t.Cleanup(func() { firewallCopyWrite = nil })
			for attempt := range 3 {
				if d, _, err := OpenFirewall(h.path, noMark); d != nil || !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("attempt %d let an unfinished import through: %v", attempt, err)
				}
			}
			firewallCopyWrite = nil
			d, result, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			if c.database == "damaged row" && (result.Recovered == nil || len(result.SetAside) != 1) {
				t.Fatalf("lost damage report: %+v", result)
			}
			want := settleCase{rows: c.want}.want()
			if rows, stamp := readStateCopy(t, h.dir); stamp == nil || stamp.Store != d.StoreID() || !reflect.DeepEqual(rows, want) {
				t.Fatalf("rows after retry = %+v, %+v", rows, stamp)
			}
			if c.hour != 0 {
				if ck, stamp := readLeaseCopy(t, h.dir); stamp == nil || stamp.Store != d.StoreID() || ck != testClock(c.hour) {
					t.Fatalf("clock after retry = %+v, %+v", ck, stamp)
				}
			}
		})
	}
}

func TestSettleReplacesAClockDirectory(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "no stamp")
	if err := os.Mkdir(filepath.Join(h.dir, firewallLeaseCopy), 0o700); err != nil {
		t.Fatal(err)
	}
	d, result, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if ck, stamp := readLeaseCopy(t, h.dir); stamp == nil || ck != testClock(5) || result.StartedEmpty || !result.Imported {
		t.Fatalf("settled = %+v, clock = %+v, %+v", result, ck, stamp)
	}
}

func TestSettleTreatsAnExistingTruncatedDatabaseAsDamage(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.write(t, FirewallJournalName, nil, nil)
	if _, err := ReadFirewallRows(h.path); !errors.Is(err, firewall.ErrStateCorrupt) {
		t.Fatalf("read-only = %v", err)
	}
	d, result, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if !result.StartedEmpty || len(result.SetAside) != 1 {
		t.Fatalf("truncation mistaken for a fresh host: %+v", result)
	}
}

func TestSettleRejectsLinkedDescendants(t *testing.T) {
	for _, name := range []string{"firewall", firewallStateCopy, firewallLeaseCopy} {
		t.Run(name, func(t *testing.T) {
			h := newSettleHost(t, "absent")
			target := newSettleHost(t, "absent")
			target.putState(t, "no stamp")
			target.putClock(t, 3, false)
			from, to := filepath.Join(h.dir, name), filepath.Join(target.dir, name)
			if name == "firewall" {
				if err := os.Remove(h.dir); err != nil {
					t.Fatal(err)
				}
				from, to = h.dir, target.dir
			}
			if err := os.Symlink(to, from); err != nil {
				t.Fatal(err)
			}
			before := filesOf(t, target.dir)
			if _, err := ReadFirewallRows(h.path); err == nil {
				t.Error("read accepted a linked descendant")
			}
			if d, _, err := OpenFirewall(h.path, noMark); d != nil || err == nil {
				t.Error("open accepted a linked descendant")
			}
			if !reflect.DeepEqual(before, filesOf(t, target.dir)) {
				t.Error("changed files outside the firewall directory")
			}
		})
	}
}

// A configured state path may be a symlink. If it moves, the open
// database must never publish its copies into the next database's tree.
func TestFirewallCopiesStayWithTheOpenDatabase(t *testing.T) {
	first := newSettleHost(t, "rows")
	second := newSettleHost(t, "rows")
	second.putState(t, "no stamp")
	second.putClock(t, 3, false)
	before := filesOf(t, second.dir)
	path := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(first.path, path); err != nil {
		t.Fatal(err)
	}
	d, _, err := OpenFirewall(path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(second.path, path); err != nil {
		t.Fatal(err)
	}
	if err = d.SaveLeaseCheckpoint(testClock(6)); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReplaceFirewallState(settleRevision, oneBlock("first")); err != nil {
		t.Fatal(err)
	}
	if err = d.RefreshCopy(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, filesOf(t, second.dir)) {
		t.Error("overwrote the other database's files")
	}
	if state, stamp := readStateCopy(t, first.dir); stamp == nil || !reflect.DeepEqual(state, oneBlock("first")) {
		t.Errorf("stale rows beside the open database: %+v", state)
	}
	if ck, stamp := readLeaseCopy(t, first.dir); stamp == nil || ck != testClock(6) {
		t.Errorf("stale clock beside the open database: %+v", ck)
	}
}

func TestSettleHoldsTheDamagedDatabaseUntilReplacement(t *testing.T) {
	for _, damage := range []string{"damaged row", "damaged journal", "damaged pages"} {
		t.Run(damage, func(t *testing.T) {
			h := newSettleHost(t, damage)
			h.putState(t, "same revision")
			tried := false
			hookBoltUpdate(t, func(db *bolt.DB, fn func(*bolt.Tx) error) error {
				if !tried {
					tried = true
					f, err := os.Open(filepath.Join(h.dir, FirewallJournalName))
					if err != nil {
						t.Fatal(err)
					}
					// #nosec G115 -- an open descriptor fits in int.
					err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
					_ = f.Close()
					if !errors.Is(err, syscall.EWOULDBLOCK) {
						t.Errorf("lock on the original during replacement = %v", err)
					}
				}
				return db.Update(fn)
			})
			d, result, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			_ = d.Close()
			if !tried || result.Recovered == nil {
				t.Fatalf("no replacement: %+v", result)
			}
		})
	}
}

func TestSettlePrunesAfterAnInterruptedReplacement(t *testing.T) {
	h := newSettleHost(t, "rows")
	for i := range 6 {
		h.write(t, fmt.Sprintf("%s.unreadable-20260102T030405Z-%d", FirewallJournalName, i), nil, nil)
	}
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	var kept []string
	for _, name := range dirNames(t, h.dir) {
		if strings.HasPrefix(name, FirewallJournalName+".unreadable-") {
			kept = append(kept, name[len(name)-1:])
		}
	}
	if strings.Join(kept, "") != "345" {
		t.Fatalf("kept %v", kept)
	}
}

// A half-built replacement is not another damaged database. In particular
// it must not take the place of a file kept for diagnosis.
func TestSettleAbandonsIncompleteReplacement(t *testing.T) {
	for _, mode := range []string{"disk full", "interrupted"} {
		t.Run(mode, func(t *testing.T) {
			h := newSettleHost(t, "damaged row")
			h.putState(t, "same revision")
			before := filesOf(t, h.dir)
			stop := errors.New("stop before replacement")
			var attempted bool
			hookBoltUpdate(t, func(db *bolt.DB, fn func(*bolt.Tx) error) error {
				if attempted {
					return db.Update(fn)
				}
				attempted = true
				if mode == "interrupted" {
					panic(stop)
				}
				return syscall.ENOSPC
			})
			func() {
				defer func() {
					if p := recover(); p != nil && p != stop {
						panic(p)
					}
				}()
				d, _, err := OpenFirewall(h.path, noMark)
				if mode != "disk full" || d != nil || !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("opening interrupted replacement: %v", err)
				}
			}()
			if !attempted || !reflect.DeepEqual(before, filesOf(t, h.dir)) {
				t.Errorf("incomplete replacement changed files: %v", dirNames(t, h.dir))
			}
			db, result, err := OpenFirewall(h.path, noMark)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if result.Recovered == nil || len(result.SetAside) != 1 {
				t.Fatalf("retry after failed replacement: %+v", result)
			}
		})
	}
}

// A kill before the exchange does not run cleanup. Only the replacement
// that became firewall.db may claim the damaged file under its old name.
func TestSettleDropsUnpublishedReplacementAfterAKill(t *testing.T) {
	h := newSettleHost(t, "damaged row")
	h.putState(t, "same revision")
	const partial = "firewall.db.unreadable-20260102T030405Z.pending"
	h.write(t, partial, []byte("cut short"), nil)
	d, result, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if result.Recovered == nil || len(result.SetAside) != 1 {
		t.Fatalf("recovery = %+v", result)
	}
	if names := dirNames(t, h.dir); len(names) != 4 {
		t.Fatalf("left a partial replacement: %v", names)
	}
}

// A restart can follow a clock correction. The file just moved is the
// evidence that an otherwise empty directory once had rows.
func TestSettleKeepsPendingDamageAcrossAClockCorrection(t *testing.T) {
	h := newSettleHost(t, "absent")
	for i := range 3 {
		h.write(t, fmt.Sprintf("state.json.unreadable-20310102T030405Z-%d", i), nil, nil)
	}
	const kept = "state.json.unreadable-20260102T030405Z"
	h.write(t, kept+".pending", []byte("damaged"), nil)
	d, result, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if !result.StartedEmpty || len(result.SetAside) != 1 || filepath.Base(result.SetAside[0]) != kept {
		t.Fatalf("lost evidence of damage: %+v", result)
	}
	if data, err := os.ReadFile(result.SetAside[0]); err != nil || string(data) != "damaged" {
		t.Fatalf("kept %q, %v", data, err)
	}
}

func TestSettleLimitsFilesDuringAnUnfinishedImport(t *testing.T) {
	h := newSettleHost(t, "absent")
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return syscall.ENOSPC }
	t.Cleanup(func() { firewallCopyWrite = nil })
	for i := range 6 {
		h.write(t, firewallStateCopy, []byte(fmt.Sprintf("{ broken %d", i)), nil)
		if d, _, err := OpenFirewall(h.path, noMark); d != nil || !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("open %d = %v", i, err)
		}
		var count int
		for _, name := range dirNames(t, h.dir) {
			if strings.HasPrefix(name, firewallStateCopy+".unreadable-") {
				count++
			}
		}
		if count != min(i+1, 3) {
			t.Errorf("after %d attempts kept %d files", i+1, count)
		}
	}
	firewallCopyWrite = nil
	d, result, err := OpenFirewall(h.path, noMark)
	if err != nil || !result.StartedEmpty || len(result.SetAside) != 3 {
		t.Fatalf("finished import = %+v, %v", result, err)
	}
	defer func() { _ = d.Close() }()
	kept := make(map[string]bool)
	for _, path := range result.SetAside {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		kept[string(data)] = true
	}
	for _, want := range []string{"{ broken 3", "{ broken 4", "{ broken 5"} {
		if !kept[want] {
			t.Fatalf("kept %v, missing %q", kept, want)
		}
	}
}

func TestSettleRereadsClockWithRowsBeforeCopying(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "no stamp")
	h.putClock(t, 3, false)
	before := filesOf(t, h.dir)
	hookBoltUpdate(t, func(db *bolt.DB, fn func(*bolt.Tx) error) error {
		return db.Update(func(tx *bolt.Tx) error {
			if err := fn(tx); err != nil {
				return err
			}
			return tx.Bucket(firewallMetaBucket).Delete(firewallLeaseKey)
		})
	})
	if d, _, err := OpenFirewall(h.path, noMark); d != nil || !errors.Is(err, firewall.ErrStateCorrupt) {
		t.Fatalf("lost clock: %v, %v", d, err)
	}
	after := filesOf(t, h.dir)
	for _, copyName := range []string{firewallStateCopy, firewallLeaseCopy} {
		if before[copyName] != after[copyName] {
			t.Errorf("%s changed before verifying the clock", copyName)
		}
	}
}

func TestSettleRespectsNewerEditsAfterACrashBetweenCopies(t *testing.T) {
	h := newSettleHost(t, "rows")
	h.putState(t, "no stamp")
	h.putClock(t, 3, false)
	stop := errors.New("stop after clock")
	firewallCopyWrite = func(dir *safepath.Dir, name string, data []byte) error {
		if name == firewallStateCopy {
			panic(stop)
		}
		return writeFirewallCopy(dir, name, data)
	}
	func() {
		defer func() {
			firewallCopyWrite = nil
			if p := recover(); p != stop {
				t.Fatalf("interruption = %v", p)
			}
		}()
		_, _, _ = OpenFirewall(h.path, noMark)
	}()
	if clock, stamp := readLeaseCopy(t, h.dir); stamp == nil || clock != testClock(3) {
		t.Fatalf("clock at the crash = %+v, %+v", clock, stamp)
	}
	data, err := json.Marshal(oneBlock("later"))
	h.write(t, firewallStateCopy, data, err)
	h.putClock(t, 2, false)
	d, result, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if rows, _, err := d.ReadFirewallState(); !result.Imported || err != nil || !reflect.DeepEqual(rows, oneBlock("later")) {
		t.Fatalf("rows after retry = %+v, %+v, %v", result, rows, err)
	}
	if ck, err := d.ReadLeaseCheckpoint(); err != nil || ck == nil || *ck != testClock(2) {
		t.Fatalf("clock after retry = %+v, %v", ck, err)
	}
}
