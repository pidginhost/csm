package store

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func readStateCopy(t *testing.T, dir string) (firewall.FirewallState, *firewall.CopyStamp) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	state, ours, err := firewall.DecodeStateFile(data)
	if err != nil {
		t.Fatal(err)
	}
	return state, ours
}

func readLeaseCopy(t *testing.T, dir string) (firewall.LeaseCheckpoint, *firewall.CopyStamp) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "lease.json"))
	if err != nil {
		t.Fatal(err)
	}
	ck, ours, err := firewall.DecodeLeaseFile(data)
	if err != nil {
		t.Fatal(err)
	}
	return ck, ours
}

// captureStderr returns what run logs.
func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = w
	csmlog.Init()
	out := make(chan string)
	go func() { data, _ := io.ReadAll(r); out <- string(data) }()
	func() {
		defer func() { os.Stderr = previous; csmlog.Init(); _ = w.Close() }()
		run()
	}()
	return <-out
}

func TestEveryChangeIsCopied(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	clock := firewall.LeaseCheckpoint{Lease: time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC), BootID: "boot"}
	// The clock waits for the first rows: a stamp names the store.
	if err := d.SaveLeaseCheckpoint(clock); err != nil {
		t.Fatal(err)
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{FirewallJournalName}) {
		t.Fatalf("files before any rows: %v", names)
	}
	next := statetest.Sample()
	for rev, state := range []firewall.FirewallState{statetest.Sample(), {}, next} {
		if _, err := d.ReplaceFirewallState(uint64(rev), state); err != nil {
			t.Fatal(err)
		}
		got, ours := readStateCopy(t, dir)
		if ours == nil || ours.Store != d.StoreID() || ours.Revision != uint64(rev+1) || !reflect.DeepEqual(got, state) {
			t.Fatalf("copy of revision %d: %+v, %+v", rev+1, ours, got)
		}
		if ck, stamp := readLeaseCopy(t, dir); ck != clock || stamp == nil || stamp.Store != d.StoreID() {
			t.Fatalf("clock copy = %+v, %+v", ck, stamp)
		}
	}
	clock.Lease = clock.Lease.Add(time.Hour)
	if err := d.SaveLeaseCheckpoint(clock); err != nil {
		t.Fatal(err)
	}
	if ck, stamp := readLeaseCopy(t, dir); ck != clock || stamp == nil || stamp.Revision != 3 {
		t.Fatalf("clock copy = %+v, %+v", ck, stamp)
	}
	for _, name := range []string{"state.json", "lease.json"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", name, info, err)
		}
	}
}

// blockFile makes writing dir/name fail, also for root.
func blockFile(t *testing.T, dir, name string) (unblock func()) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFailedCopyKeepsTheChange(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	clock := firewall.LeaseCheckpoint{Lease: time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC), BootID: "boot"}
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	unblock := blockFile(t, dir, "state.json")
	next := statetest.Sample()
	next.Blocked[1].Reason = "a private reason"
	logged := captureStderr(t, func() {
		for rev := uint64(1); rev < 4; rev++ {
			if got, err := d.ReplaceFirewallState(rev, next); err != nil || got != rev+1 {
				t.Errorf("replace = %d, %v", got, err)
			}
			if err := d.SaveLeaseCheckpoint(clock); err != nil {
				t.Error(err)
			}
			if err := d.CopyError(); err == nil {
				t.Error("a failed copy is not reported")
			}
			if err := d.RefreshCopy(); err == nil {
				t.Error("a blocked refresh reported success")
			}
		}
	})
	if n := strings.Count(logged, "\n"); n != 1 || strings.Contains(logged, "private") || strings.Contains(logged, "192.0.2.") {
		t.Fatalf("logged %d lines:\n%s", n, logged)
	}
	if got, rev, err := d.ReadFirewallState(); err != nil || rev != 4 || !reflect.DeepEqual(got, next) {
		t.Fatalf("rows = %+v, %d, %v", got, rev, err)
	}
	unblock()
	if err := d.RefreshCopy(); err != nil || d.CopyError() != nil {
		t.Fatalf("refresh = %v, %v", err, d.CopyError())
	}
	if got, ours := readStateCopy(t, dir); ours == nil || ours.Revision != 4 || !reflect.DeepEqual(got, next) {
		t.Fatalf("copy = %+v, %+v", ours, got)
	}
	// The next failure is news again.
	unblock = blockFile(t, dir, "lease.json")
	logged = captureStderr(t, func() {
		if err := d.SaveLeaseCheckpoint(clock); err != nil {
			t.Error(err)
		}
		// Copying the rows does not make the clock copy current.
		if _, err := d.ReplaceFirewallState(4, next); err != nil {
			t.Error(err)
		}
	})
	if strings.Count(logged, "\n") != 1 || d.CopyError() == nil {
		t.Fatalf("copy error %v, logged %q", d.CopyError(), logged)
	}
	unblock()
	if err := d.SaveLeaseCheckpoint(clock); err != nil || d.CopyError() != nil {
		t.Fatalf("clock saved: %v, %v", err, d.CopyError())
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{FirewallJournalName, "lease.json", "state.json"}) {
		t.Fatalf("left behind: %v", names)
	}
}

func TestThousandChangesLeaveOneCopy(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	d.db.NoSync = true // a power cut is not the subject
	state := statetest.Sample()
	logged := captureStderr(t, func() {
		for i := range 1000 {
			state.Allowed[0].Port = i + 1
			if _, err := d.ReplaceFirewallState(uint64(i), state); err != nil {
				t.Error(err)
				return
			}
			if err := d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Unix(int64(i+1), 0).UTC(), BootID: "boot"}); err != nil {
				t.Error(err)
				return
			}
		}
	})
	if logged != "" {
		t.Fatalf("logged %q", logged)
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{FirewallJournalName, "lease.json", "state.json"}) {
		t.Fatalf("files: %v", names)
	}
}

func TestFullDiskRefusesTheChange(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	if err := d.db.Close(); err != nil {
		t.Fatal(err)
	}
	limited, err := bolt.Open(filepath.Join(dir, FirewallJournalName), 0o600, &bolt.Options{MaxSize: 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	d.db = limited
	before, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	next := statetest.Sample()
	next.PortAllowed[0].Reason = strings.Repeat("x", 2*1024*1024)
	if rev, replaceErr := d.ReplaceFirewallState(1, next); replaceErr == nil || rev != 0 {
		t.Fatalf("replace = %d, %v", rev, replaceErr)
	}
	after, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("copy changed: %v", err)
	}
	if got, rev, err := d.ReadFirewallState(); err != nil || rev != 1 || !reflect.DeepEqual(got, statetest.Sample()) {
		t.Fatalf("rows = %+v, %d, %v", got, rev, err)
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{FirewallJournalName, "state.json"}) {
		t.Fatalf("files: %v", names)
	}
}

// The commit can be on disk although it was reported as failed.
func TestCopyIsBehindAfterAnUncertainCommit(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, firewall.FirewallState{}); err != nil {
		t.Fatal(err)
	}
	previous := boltUpdate
	t.Cleanup(func() { boltUpdate = previous })
	boltUpdate = func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		return errors.Join(b.Update(fn), errors.New("final sync failed"))
	}
	if _, err := d.ReplaceFirewallState(1, statetest.Sample()); !errors.Is(err, firewall.ErrStateCommitUncertain) {
		t.Fatalf("replace = %v", err)
	}
	boltUpdate = previous
	if !errors.Is(d.CopyError(), firewall.ErrStateCommitUncertain) {
		t.Fatal("the copy may be behind and nothing says so")
	}
	if _, ok := errors.AsType[*firewall.StateCommitError](d.CopyError()); ok {
		t.Fatal("copy status retained the private rows of the failed change")
	}
	if err := d.RefreshCopy(); err != nil || d.CopyError() != nil {
		t.Fatalf("refresh = %v, %v", err, d.CopyError())
	}
	if got, ours := readStateCopy(t, dir); ours == nil || ours.Revision != 2 || !reflect.DeepEqual(got, statetest.Sample()) {
		t.Fatalf("copy = %+v, %+v", ours, got)
	}
}

func TestRefreshCopyWithoutRowsWritesNothing(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"blocked":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.RefreshCopy(); err != nil {
		t.Fatal(err)
	}
	// Rows of an older version that were not taken over yet.
	if data, err := os.ReadFile(filepath.Join(dir, "state.json")); err != nil || string(data) != `{"blocked":[]}` {
		t.Fatalf("state.json = %q, %v", data, err)
	}
}

func TestRefreshCopyWritesAMissingCopy(t *testing.T) {
	dir := t.TempDir()
	d := openTestJournal(t, dir)
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	if err := d.RefreshCopy(); err != nil {
		t.Fatal(err)
	}
	if got, ours := readStateCopy(t, dir); ours == nil || !reflect.DeepEqual(got, statetest.Sample()) {
		t.Fatalf("copy = %+v, %+v", ours, got)
	}
}

func TestCopyIsBehindAfterAFailedClockSave(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, firewall.FirewallState{}); err != nil {
		t.Fatal(err)
	}
	previous := boltUpdate
	t.Cleanup(func() { boltUpdate = previous })
	boltUpdate = func(b *bolt.DB, fn func(*bolt.Tx) error) error {
		return errors.Join(b.Update(fn), errors.New("final sync failed"))
	}
	if err := d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Unix(1, 0).UTC(), BootID: "boot"}); err == nil {
		t.Fatal("a failed save reported success")
	}
	boltUpdate = previous
	if d.CopyError() == nil {
		t.Fatal("the clock copy may be behind and nothing says so")
	}
	if err := d.RefreshCopy(); err != nil || d.CopyError() != nil {
		t.Fatalf("refresh = %v, %v", err, d.CopyError())
	}
}

func TestRefreshCopyReadsBackWhatItWrote(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, statetest.Sample()); err != nil {
		t.Fatal(err)
	}
	previous := readFirewallCopy
	t.Cleanup(func() { readFirewallCopy = previous })
	readFirewallCopy = func(dir *safepath.Dir, name string) ([]byte, error) {
		data, err := previous(dir, name)
		return data[:len(data)/2], err
	}
	if err := d.RefreshCopy(); err == nil || d.CopyError() == nil {
		t.Fatalf("a cut copy passed: %v, %v", err, d.CopyError())
	}
	readFirewallCopy = previous
	if err := d.RefreshCopy(); err != nil || d.CopyError() != nil {
		t.Fatalf("refresh = %v, %v", err, d.CopyError())
	}
}

// Every change commits to the database first, so its copy costs one sync: a
// power cut leaves the previous copy or the new one, never a cut file. The
// clock and every repair of the copies are on disk when they return.
func TestOnlyClockAndRepairSyncTheCopyDirectory(t *testing.T) {
	d := openTestJournal(t, t.TempDir())
	if _, err := d.ReplaceFirewallState(0, firewall.FirewallState{}); err != nil {
		t.Fatal(err)
	}
	previous, syncs := syncFirewallCopies, 0
	t.Cleanup(func() { syncFirewallCopies = previous })
	var fail error
	syncFirewallCopies = func(dir *safepath.Dir) error {
		syncs++
		return errors.Join(previous(dir), fail)
	}
	for _, step := range []struct {
		name  string
		run   func() error
		syncs int
	}{
		{"change", func() error { _, err := d.ReplaceFirewallState(1, statetest.Sample()); return err }, 0},
		{"clock", func() error {
			return d.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: time.Unix(1, 0).UTC(), BootID: "boot"})
		}, 1},
		{"repair", d.RefreshCopy, 1},
	} {
		syncs = 0
		if err := step.run(); err != nil || syncs != step.syncs {
			t.Fatalf("%s: %v, %d directory syncs, want %d", step.name, err, syncs, step.syncs)
		}
	}
	fail = errors.New("sync failed")
	if err := d.RefreshCopy(); !errors.Is(err, fail) || !errors.Is(d.CopyError(), fail) {
		t.Fatalf("a repair that is not on disk passed: %v, %v", err, d.CopyError())
	}
	fail = nil
	if err := d.RefreshCopy(); err != nil || d.CopyError() != nil {
		t.Fatalf("repair = %v, %v", err, d.CopyError())
	}
}

func TestFirewallCloseSyncsTheLastRowBeforeUnlocking(t *testing.T) {
	dir := t.TempDir()
	db, _, err := OpenFirewall(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ReplaceFirewallState(1, oneBlock("last")); err != nil {
		t.Fatal(err)
	}
	previous := syncFirewallCopies
	t.Cleanup(func() { syncFirewallCopies = previous })
	syncFirewallCopies = func(root *safepath.Dir) error {
		if _, statErr := root.Stat(firewallStateCopy); statErr != nil {
			t.Errorf("lost the directory before sync: %v", statErr)
		}
		if _, readErr := db.ReadLeaseCheckpoint(); readErr != nil {
			t.Errorf("unlocked before sync: %v", readErr)
		}
		return errCrash
	}
	if err = db.Close(); !errors.Is(err, errCrash) {
		t.Errorf("close did not report the failed sync: %v", err)
	}
	if err = db.Close(); err != nil {
		t.Errorf("repeat close returned the previous sync error: %v", err)
	}
	if !errors.Is(db.CopyError(), errCrash) {
		t.Errorf("close left a failed copy marked current: %v", db.CopyError())
	}
	if err = db.RefreshCopy(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("refresh on a closed database: %v", err)
	}
	syncFirewallCopies = previous
	reopened, _, err := OpenFirewall(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := reopened.SavedRows(); err != nil || !reflect.DeepEqual(rows, oneBlock("last")) {
		t.Fatalf("reopened rows = %+v, %v", rows, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRowSaveCannotClearCopyErrorBeforeSync(t *testing.T) {
	dir := t.TempDir()
	db := openTestJournal(t, dir)
	if _, err := db.ReplaceFirewallState(0, oneBlock("before")); err != nil {
		t.Fatal(err)
	}
	unblock := blockFile(t, dir, firewallStateCopy)
	if _, err := db.ReplaceFirewallState(1, oneBlock("missing")); err != nil || db.CopyError() == nil {
		t.Fatalf("blocked copy: %v, %v", err, db.CopyError())
	}
	unblock()
	previous := syncFirewallCopies
	t.Cleanup(func() { syncFirewallCopies = previous })
	syncFirewallCopies = func(*safepath.Dir) error { return errCrash }
	if _, err := db.ReplaceFirewallState(2, oneBlock("visible")); err != nil || !errors.Is(db.CopyError(), errCrash) {
		t.Fatalf("repair before sync: %v, %v", err, db.CopyError())
	}
	syncFirewallCopies = previous
	if err := db.SaveLeaseCheckpoint(testClock(5)); err != nil || db.CopyError() != nil {
		t.Fatalf("clock save did not finish the repair: %v, %v", err, db.CopyError())
	}
	if rows, stamp := readStateCopy(t, dir); stamp == nil || stamp.Revision != 3 || !reflect.DeepEqual(rows, oneBlock("visible")) {
		t.Fatalf("repaired copy = %+v, %+v", rows, stamp)
	}
}

func TestPrepareDowngradeRequiresDurableCopies(t *testing.T) {
	for _, tc := range []struct{ database, file string }{
		{"rows", "older revision"}, {"not a database", "older revision"},
		{"absent", "older revision"}, {"absent", "no stamp"}, {"absent", "clock only"},
	} {
		t.Run(tc.database+"/"+tc.file, func(t *testing.T) {
			h := newSettleHost(t, tc.database)
			if tc.file == "clock only" {
				data, err := firewall.EncodeLeaseCopy(testClock(7), h.store, 1)
				h.write(t, firewallLeaseCopy, data, err)
			} else {
				h.putState(t, tc.file)
			}
			previous := syncFirewallCopies
			t.Cleanup(func() { syncFirewallCopies = previous })
			syncFirewallCopies = func(*safepath.Dir) error { return errCrash }
			if note, err := PrepareFirewallDowngrade(h.path); !errors.Is(err, errCrash) || note != "" {
				t.Fatalf("downgrade without a durable copy: %q, %v", note, err)
			}
		})
	}
}
