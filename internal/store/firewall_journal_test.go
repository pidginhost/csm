package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

func openTestJournal(t *testing.T, dir string) *FirewallDB {
	t.Helper()
	j, err := openUnsettled(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

// openUnsettled opens or creates the database in dir without looking at the
// files beside it.
func openUnsettled(dir string) (*FirewallDB, error) {
	root, err := safepath.OpenDir(dir)
	if err != nil {
		return nil, err
	}
	f, err := root.OpenFile(FirewallJournalName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	j, err := openFirewallDB(root, f, journalCreate)
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	j.dir = root
	return j, nil
}

// firewallTestDir is a firewall directory OpenFirewall accepts.
func firewallTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "firewall")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func journalRecord(id string, at time.Time) firewall.JournalRecord {
	return firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: id, Operation: "block", Target: "192.0.2.1", Actor: "cli", Reason: "test"},
		After: firewall.JournalRows{Blocked: []firewall.BlockedEntry{{
			IP: "192.0.2.1", Reason: "test", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}}},
		Phase: firewall.JournalPlanned, CreatedAt: at, UpdatedAt: at, Version: 1,
	}
}

func finishJournal(t *testing.T, j *FirewallDB, id, phase string, at time.Time) firewall.JournalRecord {
	t.Helper()
	rec, err := j.FinishFirewallAction(id, phase, "done", at, nil)
	if err != nil {
		t.Fatalf("finish %s: %v", id, err)
	}
	return rec
}

func TestFirewallJournalRoundTrip(t *testing.T) {
	dir, at := t.TempDir(), time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	j := openTestJournal(t, dir)
	want := journalRecord("a", at)
	want.Request.TTL = time.Hour
	want.AuditTarget = "::ffff:" + want.Request.Target
	if err := j.BeginFirewallAction(want); err != nil {
		t.Fatal(err)
	}
	if open, err := j.OpenFirewallActions(); err != nil || len(open) != 1 || !reflect.DeepEqual(open[0], want) {
		t.Fatalf("open = %+v, %v", open, err)
	}
	left := time.Hour - time.Second
	if _, err := j.FinishFirewallAction("a", firewall.JournalApplied, "done", at.Add(time.Second), &left); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, FirewallJournalName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v, %v", info, err)
	}

	j = openTestJournal(t, dir)
	want.Phase, want.Detail, want.Version, want.AuditPending = firewall.JournalApplied, "done", 2, true
	want.AppliedTTL = &left
	want.UpdatedAt = at.Add(time.Second)
	if got, err := j.FirewallActionRecord("a"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("record = %+v, %v\nwant %+v", got, err, want)
	}
	if err := j.AckFirewallAudit("a", 1); err != nil {
		t.Fatal(err)
	}
	if left, err := j.UndeliveredFirewallActions(); err != nil || len(left) != 1 {
		t.Fatalf("an old acknowledgement cleared the audit: %v, %v", left, err)
	}
	if err := j.AckFirewallAudit("a", 2); err != nil {
		t.Fatal(err)
	}
	if left, err := j.UndeliveredFirewallActions(); err != nil || len(left) != 0 {
		t.Fatalf("undelivered = %v, %v", left, err)
	}
	if _, err := j.FirewallActionRecord("missing"); !errors.Is(err, firewall.ErrActionMissing) {
		t.Fatalf("missing record: %v", err)
	}
}

func TestFirewallJournalRefusesDuplicateID(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	if err := j.BeginFirewallAction(journalRecord("a", at)); err != nil {
		t.Fatal(err)
	}
	if err := j.BeginFirewallAction(journalRecord("a", at)); err == nil {
		t.Fatal("a second record took the same ID")
	}
	if err := j.BeginFirewallAction(journalRecord("", at)); err == nil {
		t.Fatal("a record without an ID was stored")
	}
}

func TestFirewallJournalFinishClosedRecordRefused(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	for _, end := range []string{firewall.JournalApplied, firewall.JournalFailed, firewall.JournalSuperseded} {
		if err := j.BeginFirewallAction(journalRecord(end, at)); err != nil {
			t.Fatal(err)
		}
		finishJournal(t, j, end, firewall.JournalUnknown, at)
		if open, _ := j.OpenFirewallActions(); len(open) != 1 {
			t.Fatalf("an unknown action is not open: %v", open)
		}
		if rec := finishJournal(t, j, end, end, at); rec.Version != 3 {
			t.Fatalf("version = %d", rec.Version)
		}
		if _, err := j.FinishFirewallAction(end, firewall.JournalFailed, "", at, nil); err == nil {
			t.Fatalf("a closed %s record changed", end)
		}
	}
	if err := j.BeginFirewallAction(journalRecord("p", at)); err != nil {
		t.Fatal(err)
	}
	if _, err := j.FinishFirewallAction("p", firewall.JournalPlanned, "", at, nil); err == nil {
		t.Fatal("planned was accepted as an outcome")
	}
}

func TestFirewallJournalUnknownAuditVersion(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	if err := j.BeginFirewallAction(journalRecord("a", at)); err != nil {
		t.Fatal(err)
	}
	left := 59 * time.Second
	unknown, finishErr := j.FinishFirewallAction("a", firewall.JournalUnknown, "reply lost", at, &left)
	if finishErr != nil {
		t.Fatal(finishErr)
	}
	if _, err := j.FinishFirewallAction("a", firewall.JournalUnknown, "again", at, nil); err == nil {
		t.Error("repeated unknown created another audit")
	}
	applied := finishJournal(t, j, "a", firewall.JournalApplied, at)
	if err := j.AckFirewallAudit("a", unknown.Version); err != nil {
		t.Fatal(err)
	}
	due, err := j.UndeliveredFirewallActions()
	if err != nil || len(due) != 1 || due[0].Phase != firewall.JournalApplied || due[0].Version != 3 || applied.Version != 3 ||
		due[0].AppliedTTL == nil || *due[0].AppliedTTL != left {
		t.Fatalf("audit after a late acknowledgement: %+v, %v", due, err)
	}
}

func TestFirewallJournalReadErrorReturnsNoWork(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	for _, id := range []string{"a", "b"} {
		if err := j.BeginFirewallAction(journalRecord(id, at)); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(journalActions)
		return b.Put([]byte("b"), bytes.Replace(b.Get([]byte("b")), []byte(`"version":1`), []byte(`"version":"bad"`), 1))
	}); err != nil {
		t.Fatal(err)
	}
	if open, err := j.OpenFirewallActions(); err == nil || len(open) != 0 {
		t.Fatalf("returned %d records from a damaged journal: %v", len(open), err)
	}
	if rec, err := j.FirewallActionRecord("b"); err == nil || !reflect.DeepEqual(rec, firewall.JournalRecord{}) {
		t.Fatalf("read returned a partial record, phase %q: %v", rec.Phase, err)
	}
}

func TestFirewallJournalInvalidOrderKey(t *testing.T) {
	for _, action := range []string{"list", "sweep"} {
		t.Run(action, func(t *testing.T) {
			j, at := openTestJournal(t, t.TempDir()), time.Now()
			if err := j.BeginFirewallAction(journalRecord("a", at)); err != nil {
				t.Fatal(err)
			}
			if err := j.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(journalOrder).Put([]byte("bad"), nil)
			}); err != nil {
				t.Fatal(err)
			}
			if action == "list" {
				if open, err := j.OpenFirewallActions(); err == nil || len(open) != 0 {
					t.Fatalf("list accepted damaged order: %+v, %v", open, err)
				}
			} else if n, err := j.Sweep(at); n != 0 || err == nil {
				t.Fatalf("sweep accepted damaged order: %d, %v", n, err)
			}
		})
	}
}

func TestFirewallJournalUndoReservedOnce(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	undo := func(id string) error {
		rec := journalRecord(id, at)
		rec.Request.UndoOf = "a"
		return j.BeginFirewallAction(rec)
	}
	if err := j.BeginFirewallAction(journalRecord("a", at)); err != nil {
		t.Fatal(err)
	}
	if err := undo("early"); err == nil {
		t.Fatal("an open action was undone")
	}
	finishJournal(t, j, "a", firewall.JournalApplied, at)
	for i, freed := range []string{firewall.JournalFailed, firewall.JournalSuperseded} {
		id := fmt.Sprint("u", i)
		if err := undo(id); err != nil {
			t.Fatal(err)
		}
		if err := undo(id + "again"); !errors.Is(err, firewall.ErrActionUndone) {
			t.Fatalf("second undo: %v", err)
		}
		finishJournal(t, j, id, freed, at)
	}
	if err := undo("last"); err != nil {
		t.Fatal(err)
	}
	finishJournal(t, j, "last", firewall.JournalApplied, at)
	if err := undo("later"); !errors.Is(err, firewall.ErrActionUndone) {
		t.Fatalf("undo of an undone action: %v", err)
	}
	if rec, err := j.FirewallActionRecord("a"); err != nil || rec.UndoneBy != "last" {
		t.Fatalf("undone by %q, %v", rec.UndoneBy, err)
	}
}

func TestFirewallJournalUndoSurvivesRestart(t *testing.T) {
	dir, at := t.TempDir(), time.Now()
	j := openTestJournal(t, dir)
	if err := j.BeginFirewallAction(journalRecord("a", at)); err != nil {
		t.Fatal(err)
	}
	original := finishJournal(t, j, "a", firewall.JournalApplied, at)
	if err := j.AckFirewallAudit("a", original.Version); err != nil {
		t.Fatal(err)
	}
	undo := journalRecord("undo", at)
	undo.Request.UndoOf = "a"
	retry := undo
	retry.Request.ID = "retry"
	check := func(db *FirewallDB, want string) {
		t.Helper()
		if got, err := db.FirewallActionRecord("a"); err != nil || got.UndoneBy != want {
			t.Fatalf("undone by %q, want %q, err %v", got.UndoneBy, want, err)
		}
	}
	if err := j.BeginFirewallAction(undo); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{firewall.JournalPlanned, firewall.JournalUnknown} {
		if phase == firewall.JournalUnknown {
			finishJournal(t, j, "undo", phase, at)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
		j = openTestJournal(t, dir)
		check(j, "")
		if err := j.BeginFirewallAction(retry); !errors.Is(err, firewall.ErrActionUndone) {
			t.Fatalf("second undo while %s: %v", phase, err)
		}
		if n, err := j.Sweep(at.Add(time.Hour)); err != nil || n != 0 {
			t.Fatalf("sweep while %s: removed %d, err %v", phase, n, err)
		}
	}
	// Force bbolt to reject the commit after all of its writes were queued.
	j.db.MaxSize = 1
	_, err := j.FinishFirewallAction("undo", firewall.JournalApplied, strings.Repeat("x", 1<<20), at, nil)
	j.db.MaxSize = 0
	if !errors.Is(err, bolterrors.ErrMaxSizeReached) {
		t.Fatalf("commit without disk space: %v", err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openTestJournal(t, dir)
	check(j, "")
	if rec, err := j.FirewallActionRecord("undo"); err != nil || rec.Phase != firewall.JournalUnknown {
		t.Fatalf("failed transaction changed undo: %+v, %v", rec, err)
	}
	if err := j.BeginFirewallAction(retry); !errors.Is(err, firewall.ErrActionUndone) {
		t.Fatalf("failed transaction lost the reservation: %v", err)
	}
	backupDir := t.TempDir()
	if err := j.SnapshotArchive(backupDir); err != nil {
		t.Fatal(err)
	}
	backup := openTestJournal(t, backupDir)
	check(backup, "")
	if err := backup.BeginFirewallAction(retry); err != nil {
		t.Fatalf("snapshot kept the reservation: %v", err)
	}
	finishJournal(t, j, "undo", firewall.JournalApplied, at)
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openTestJournal(t, dir)
	check(j, "undo")
	if n, err := j.Sweep(at.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("settled undo still pinned the original: removed %d, err %v", n, err)
	}
}

func TestFirewallJournalConcurrentUndo(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	if err := j.BeginFirewallAction(journalRecord("original", at)); err != nil {
		t.Fatal(err)
	}
	finishJournal(t, j, "original", firewall.JournalApplied, at)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, id := range []string{"a", "b"} {
		go func() {
			rec := journalRecord(id, at)
			rec.Request.UndoOf = "original"
			<-start
			results <- j.BeginFirewallAction(rec)
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, firewall.ErrActionUndone) {
		t.Fatalf("undo results: %v, %v", first, second)
	}
	open, err := j.OpenFirewallActions()
	if err != nil || len(open) != 1 || open[0].Request.UndoOf != "original" {
		t.Fatalf("open = %+v, %v", open, err)
	}
	if rec, err := j.FirewallActionRecord("original"); err != nil || rec.UndoneBy != "" {
		t.Fatalf("pending undo marked original: %+v, %v", rec, err)
	}
	finishJournal(t, j, open[0].Request.ID, firewall.JournalFailed, at)
	if rec, err := j.FirewallActionRecord("original"); err != nil || rec.UndoneBy != "" {
		t.Fatalf("failed undo marked original: %+v, %v", rec, err)
	}
}

func TestFirewallJournalFailedUndoTransaction(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	if err := j.BeginFirewallAction(journalRecord("a", at)); err != nil {
		t.Fatal(err)
	}
	base := finishJournal(t, j, "a", firewall.JournalApplied, at)
	if err := j.AckFirewallAudit("a", base.Version); err != nil {
		t.Fatal(err)
	}
	undo := journalRecord("undo", at)
	undo.Request.UndoOf = "a"
	bad := undo
	bad.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := j.BeginFirewallAction(bad); err == nil {
		t.Fatal("invalid intent committed")
	}
	if err := j.BeginFirewallAction(undo); err != nil {
		t.Fatalf("failed begin kept the reservation: %v", err)
	}
	if got, err := j.FinishFirewallAction("undo", firewall.JournalApplied, "", bad.CreatedAt, nil); err == nil || got.Phase == firewall.JournalApplied {
		t.Errorf("reported uncommitted outcome %q, err %v", got.Phase, err)
	}
	if n, err := j.Sweep(at.Add(time.Hour)); err != nil || n != 0 {
		t.Errorf("sweep dropped the original: removed %d, err %v", n, err)
	}
	finishJournal(t, j, "undo", firewall.JournalSuperseded, at)
	if rec, err := j.FirewallActionRecord("a"); err != nil || rec.UndoneBy != "" {
		t.Fatalf("superseded undo marked original: %+v, %v", rec, err)
	}
}

func TestFirewallJournalRefusesUndoOfSummary(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	flush := journalRecord("flush", at)
	flush.Request.Operation, flush.Request.Target = "flush", "*"
	flush.After = firewall.JournalRows{}
	flush.Summary = &firewall.JournalSummary{Count: 1, Digest: "digest"}
	if err := j.BeginFirewallAction(flush); err != nil {
		t.Fatal(err)
	}
	finishJournal(t, j, "flush", firewall.JournalApplied, at)
	undo := journalRecord("undo", at)
	undo.Request.UndoOf = "flush"
	if err := j.BeginFirewallAction(undo); err == nil {
		t.Fatal("accepted undo without rows to restore")
	}
}

func TestFirewallJournalRejectsInvalidIntent(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	for _, tc := range []struct {
		name string
		edit func(*firewall.JournalRecord)
	}{
		{"already undone", func(r *firewall.JournalRecord) { r.UndoneBy = "unapplied" }},
		{"pending audit", func(r *firewall.JournalRecord) { r.AuditPending = true }},
		{"invalid ID", func(r *firewall.JournalRecord) { r.Request.ID = "\xff" }},
		{"wrong version", func(r *firewall.JournalRecord) { r.Version = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := journalRecord(tc.name, at)
			tc.edit(&rec)
			if err := j.BeginFirewallAction(rec); err == nil {
				t.Fatal("invalid intent accepted")
			}
		})
	}
	if open, err := j.OpenFirewallActions(); err != nil || len(open) != 0 {
		t.Fatalf("open = %+v, %v", open, err)
	}
}

func TestFirewallJournalSetsUnreadableFileAside(t *testing.T) {
	garbage := bytes.Repeat([]byte("not a database\n"), 4096)
	badRecord := func(t *testing.T, path string) {
		j := openTestJournal(t, filepath.Dir(path))
		if err := j.BeginFirewallAction(journalRecord("a", time.Now())); err != nil {
			t.Fatal(err)
		}
		if err := j.db.Update(func(tx *bolt.Tx) error {
			return tx.Bucket(journalActions).Put([]byte("a"), []byte("{"))
		}); err != nil {
			t.Fatal(err)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for name, damage := range map[string]func(*testing.T, string){
		"garbage": func(t *testing.T, path string) {
			if err := os.WriteFile(path, garbage, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"short": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"record": badRecord,
	} {
		t.Run(name, func(t *testing.T) {
			dir := firewallTestDir(t)
			path := filepath.Join(dir, FirewallJournalName)
			damage(t, path)
			checkJournalSetAside(t, dir)
		})
	}
}

func TestFirewallJournalLockedFileStays(t *testing.T) {
	dir := t.TempDir()
	openTestJournal(t, dir)
	j, err := openUnsettled(dir)
	if !errors.Is(err, bolterrors.ErrTimeout) || j != nil {
		t.Fatalf("second open: %v, %v", j, err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatalf("a file in use was moved: %v", files)
	}
}

func TestDamagedJournalNeedsProof(t *testing.T) {
	for _, cause := range []error{
		nil, os.ErrPermission, syscall.EACCES, syscall.EIO, syscall.ENOSPC, syscall.EDQUOT,
		bolterrors.ErrTimeout, bolterrors.ErrMaxSizeReached, bolterrors.ErrInvalidMapping,
		io.ErrShortWrite, io.ErrUnexpectedEOF, io.ErrClosedPipe, errors.New("file resize failed"),
	} {
		if damagedJournal(cause) || damagedJournal(fmt.Errorf("opening: %w", cause)) {
			t.Errorf("would move the journal for %v", cause)
		}
	}
}

type failedJournalRead struct{ err error }

func (r failedJournalRead) ReadAt([]byte, int64) (int, error) { return 0, r.err }

func TestFirewallJournalMetadataIOError(t *testing.T) {
	for _, cause := range []error{syscall.EIO, io.ErrUnexpectedEOF} {
		err := checkJournalPages(failedJournalRead{cause}, 16384)
		if !errors.Is(err, cause) || damagedJournal(err) {
			t.Fatalf("metadata read failure %v became %v", cause, err)
		}
	}
}

func TestFirewallJournalDamagedPages(t *testing.T) {
	inChild(t, "TestFirewallJournalDamagedPages", func() {
		for name, damage := range map[string]func(*testing.T, string){
			"freelist": corruptLastPage, "truncated": truncatePages,
		} {
			t.Run(name, func(t *testing.T) {
				dir := firewallTestDir(t)
				if err := openTestJournal(t, dir).Close(); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, FirewallJournalName)
				damage(t, path)
				checkJournalSetAside(t, dir)
			})
		}
	})
}

func TestFirewallJournalDamagedRecordsAndIndexes(t *testing.T) {
	for name, damage := range map[string]func(*bolt.Tx) error{
		"null": func(tx *bolt.Tx) error {
			return tx.Bucket(journalActions).Put([]byte("a"), []byte("null"))
		},
		"wrong ID": func(tx *bolt.Tx) error {
			b := tx.Bucket(journalActions)
			return b.Put([]byte("a"), b.Get([]byte("b")))
		},
		"unknown phase": func(tx *bolt.Tx) error {
			b := tx.Bucket(journalActions)
			return b.Put([]byte("a"), bytes.Replace(b.Get([]byte("a")), []byte("planned"), []byte("invalid"), 1))
		},
		"version would wrap on finish": func(tx *bolt.Tx) error {
			rec, err := readJournalRecord(tx, "a")
			if err != nil {
				return err
			}
			rec.Phase, rec.Version = firewall.JournalUnknown, ^uint64(0)
			return putJournalRecord(tx, rec)
		},
		"short order key": func(tx *bolt.Tx) error {
			return tx.Bucket(journalOrder).Put([]byte("bad"), nil)
		},
		"missing order": func(tx *bolt.Tx) error {
			return tx.DeleteBucket(journalOrder)
		},
		"missing open": func(tx *bolt.Tx) error {
			return tx.Bucket(journalOpen).Delete([]byte("a"))
		},
		"stray audit": func(tx *bolt.Tx) error {
			return tx.Bucket(journalUndelivered).Put([]byte("other"), []byte{1})
		},
		"lost reservation": func(tx *bolt.Tx) error {
			return tx.Bucket(journalUndoing).Delete([]byte("b"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, at := firewallTestDir(t), time.Now()
			j := openTestJournal(t, dir)
			if err := j.BeginFirewallAction(journalRecord("b", at)); err != nil {
				t.Fatal(err)
			}
			finishJournal(t, j, "b", firewall.JournalApplied, at)
			undo := journalRecord("a", at)
			undo.Request.UndoOf = "b"
			if err := j.BeginFirewallAction(undo); err != nil {
				t.Fatal(err)
			}
			if err := j.db.Update(damage); err != nil {
				t.Fatal(err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			checkJournalSetAside(t, dir)
		})
	}
}

func checkJournalSetAside(t *testing.T, dir string) {
	t.Helper()
	was, err := os.ReadFile(filepath.Join(dir, FirewallJournalName))
	if err != nil {
		t.Fatal(err)
	}
	j, settled, err := OpenFirewall(filepath.Dir(dir), nil)
	if j != nil {
		defer func() { _ = j.Close() }()
	}
	if err != nil || len(settled.SetAside) != 1 || j == nil {
		t.Fatalf("settled %+v, err %v", settled, err)
	}
	if kept, err := os.ReadFile(settled.SetAside[0]); err != nil || !bytes.Equal(kept, was) {
		t.Fatalf("the damaged journal was not preserved: %v", err)
	}
	if err := j.BeginFirewallAction(journalRecord("a", time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if open, err := openTestJournal(t, dir).OpenFirewallActions(); err != nil || len(open) != 1 || open[0].Request.ID != "a" {
		t.Fatalf("replacement journal lost its intent: %v, %v", open, err)
	}
}

func TestFirewallJournalPrivateFile(t *testing.T) {
	for _, link := range []struct {
		name string
		make func(string, string) error
	}{{"symlink", os.Symlink}, {"hardlink", os.Link}} {
		t.Run(link.name, func(t *testing.T) {
			dir := firewallTestDir(t)
			other := filepath.Join(t.TempDir(), "other")
			if err := os.WriteFile(other, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := link.make(other, filepath.Join(dir, FirewallJournalName)); err != nil {
				t.Fatal(err)
			}
			j, settled, err := OpenFirewall(filepath.Dir(dir), nil)
			if j != nil {
				_ = j.Close()
			}
			if j != nil || err == nil || len(settled.SetAside) != 0 {
				t.Fatalf("opened or moved link: %+v, %v", settled, err)
			}
			if info, err := os.Stat(other); err != nil || info.Size() != 0 {
				t.Fatalf("link target changed: %v, %v", info, err)
			}
		})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, FirewallJournalName)
	if err := openTestJournal(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	openTestJournal(t, dir)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("journal reopened with unsafe permissions: %v, %v", info, err)
	}
}

// A waiter can lock the old inode after the first opener repaired the file.
func TestFirewallJournalReplacedWhileWaiting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FirewallJournalName)
	root, err := safepath.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	waiting, err := root.OpenFile(FirewallJournalName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiting.Close() }()
	if err := os.Rename(path, path+".unreadable"); err != nil {
		t.Fatal(err)
	}
	openTestJournal(t, dir)
	if err := checkJournalFile(root, waiting); err == nil || damagedJournal(err) {
		t.Fatalf("waiter can replace the new journal: %v", err)
	}
}

func TestFirewallJournalSweepKeepsOpenAndUndelivered(t *testing.T) {
	dir, at := t.TempDir(), time.Now().Add(-48*time.Hour)
	j := openTestJournal(t, dir)
	j.db.NoSync = true
	add := func(id string, at time.Time, phase string, ack bool) {
		if err := j.BeginFirewallAction(journalRecord(id, at)); err != nil {
			t.Fatal(err)
		}
		if phase == "" {
			return
		}
		rec := finishJournal(t, j, id, phase, at)
		if ack {
			if err := j.AckFirewallAudit(id, rec.Version); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("open", at, "", false)
	add("undelivered", at, firewall.JournalApplied, false)
	for i := range maxClosedFirewallActions + 5 {
		add(fmt.Sprintf("c%04d", i), at.Add(time.Duration(i+1)*time.Second), firewall.JournalApplied, true)
	}
	if n, err := j.Sweep(time.Time{}); err != nil || n != 5 {
		t.Fatalf("sweep removed %d, %v", n, err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openTestJournal(t, dir)
	if _, err := j.FirewallActionRecord("c0004"); !errors.Is(err, firewall.ErrActionMissing) {
		t.Fatalf("an old record stayed: %v", err)
	}
	add("fresh", time.Now(), firewall.JournalApplied, true)
	if _, err := j.Sweep(time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for id, kept := range map[string]bool{"open": true, "undelivered": true, "fresh": true, "c0005": false, "c1004": false} {
		if _, err := j.FirewallActionRecord(id); (err == nil) != kept {
			t.Fatalf("%s kept = %v, want %v", id, err == nil, kept)
		}
	}
}

func TestFirewallJournalSweepCommitFailure(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	// A single transaction leaves few free pages for the first sweep.
	if err := j.db.Update(func(tx *bolt.Tx) error {
		for i := range 256 {
			rec := journalRecord(fmt.Sprint(i), at.Add(time.Duration(i)*time.Second))
			rec.Phase, rec.Version = firewall.JournalApplied, 2
			if err := tx.Bucket(journalOrder).Put(journalOrderKey(rec), nil); err != nil {
				return err
			}
			if err := putJournalRecord(tx, rec); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	j.db.MaxSize = 1
	n, err := j.Sweep(at.Add(128 * time.Second))
	j.db.MaxSize = 0
	if !errors.Is(err, bolterrors.ErrMaxSizeReached) || n != 0 {
		t.Fatalf("failed sweep reported %d removals, err %v", n, err)
	}
	if _, err := j.FirewallActionRecord("0"); err != nil {
		t.Fatalf("failed sweep removed a record: %v", err)
	}
}

func TestFirewallJournalSnapshotDisarmsOpen(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	for _, id := range []string{"planned", "unknown", "applied"} {
		if err := j.BeginFirewallAction(journalRecord(id, at)); err != nil {
			t.Fatal(err)
		}
	}
	finishJournal(t, j, "unknown", firewall.JournalUnknown, at)
	finishJournal(t, j, "applied", firewall.JournalApplied, at)
	dir := t.TempDir()
	path := filepath.Join(dir, FirewallJournalName)
	if err := j.SnapshotArchive(dir); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot: %v, %v", info, err)
	}
	if open, err := j.OpenFirewallActions(); err != nil || len(open) != 2 {
		t.Fatalf("the source changed: %v, %v", open, err)
	}
	restored := openTestJournal(t, dir)
	if open, err := restored.OpenFirewallActions(); err != nil || len(open) != 0 {
		t.Fatalf("open after restore: %v, %v", open, err)
	}
	if left, err := restored.UndeliveredFirewallActions(); err != nil || len(left) != 0 {
		t.Fatalf("a restore would send old audit records: %v, %v", left, err)
	}
	for id, phase := range map[string]string{"planned": firewall.JournalSuperseded, "unknown": firewall.JournalSuperseded, "applied": firewall.JournalApplied} {
		if rec, err := restored.FirewallActionRecord(id); err != nil || rec.Phase != phase {
			t.Fatalf("%s = %q, %v", id, rec.Phase, err)
		}
	}
}

func TestFirewallJournalSnapshotFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FirewallJournalName)
	j := openTestJournal(t, t.TempDir())
	if err := os.WriteFile(path, []byte("prior"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := j.SnapshotArchive(dir); !errors.Is(err, os.ErrExist) {
		t.Fatalf("snapshot over an existing file: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.SnapshotArchive(dir); !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
		t.Fatalf("snapshot of a closed journal: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != FirewallJournalName {
		t.Fatalf("failed snapshot left files: %v, %v", files, err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "prior" {
		t.Fatalf("prior file changed: %q, %v", data, err)
	}
}

func TestLaterFirewallActions(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i, id := range []string{"z", "a", "m"} {
		if err := j.BeginFirewallAction(journalRecord(id, at.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[string]string{"z": "am", "a": "m", "m": ""} {
		later, err := j.LaterFirewallActions(id)
		var got string
		for _, rec := range later {
			got += rec.Request.ID
		}
		if err != nil || got != want {
			t.Fatalf("after %s: %q, %v", id, got, err)
		}
	}
	if _, err := j.LaterFirewallActions("missing"); !errors.Is(err, firewall.ErrActionMissing) {
		t.Fatal(err)
	}
}

// Neither the wall clock nor two random IDs say which change came first.
func TestLaterFirewallActionsFollowWrites(t *testing.T) {
	dir, at := t.TempDir(), time.Now()
	j := openTestJournal(t, dir)
	for i, id := range []string{"z", "a", "m"} {
		when := at
		if i == 2 {
			when = at.Add(-time.Hour)
		}
		if err := j.BeginFirewallAction(journalRecord(id, when)); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openTestJournal(t, dir)
	for id, want := range map[string]string{"z": "am", "a": "m", "m": ""} {
		later, err := j.LaterFirewallActions(id)
		var got string
		for _, rec := range later {
			got += rec.Request.ID
		}
		if err != nil || got != want {
			t.Errorf("after %s: %q, want %q, %v", id, got, want, err)
		}
	}
}

// While an audit pins an old action a sweep can trim a newer one. The
// remaining history cannot prove that the target has not changed.
func TestLaterFirewallActionsDetectTrimmedHistory(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	for i, id := range []string{"pinned", "removed", "kept"} {
		when := at.Add(time.Duration(i) * time.Minute)
		if err := j.BeginFirewallAction(journalRecord(id, when)); err != nil {
			t.Fatal(err)
		}
		rec := finishJournal(t, j, id, firewall.JournalApplied, when)
		if id != "pinned" {
			if err := j.AckFirewallAudit(id, rec.Version); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := j.Sweep(at.Add(2 * time.Minute)); err != nil || n != 1 {
		t.Fatalf("swept %d, %v", n, err)
	}
	if later, err := j.LaterFirewallActions("pinned"); !errors.Is(err, firewall.ErrActionStale) || len(later) != 0 {
		t.Fatalf("accepted partial history: %+v, %v", later, err)
	}
	if later, err := j.LaterFirewallActions("kept"); err != nil || len(later) != 0 {
		t.Fatalf("lost current history: %+v, %v", later, err)
	}
}

func TestLaterFirewallActionsAcrossOrderFormats(t *testing.T) {
	dir, at := t.TempDir(), time.Now()
	j := openTestJournal(t, dir)
	// Older journals stored only the time and ID key.
	if err := j.db.Update(func(tx *bolt.Tx) error {
		for i, id := range []string{"a", "b"} {
			rec := journalRecord(id, at.Add(time.Duration(i)*time.Minute))
			if err := putJournalRecord(tx, rec); err != nil {
				return err
			}
			if err := tx.Bucket(journalOrder).Put(journalOrderKey(rec), nil); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openTestJournal(t, dir)
	if err := j.BeginFirewallAction(journalRecord("c", at.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	later, err := j.LaterFirewallActions("a")
	if err != nil || len(later) != 2 || later[0].Request.ID != "b" || later[1].Request.ID != "c" {
		t.Fatalf("mixed order: %+v, %v", later, err)
	}
}

func TestLaterFirewallActionsRefusesDuplicateOrder(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now()
	a, b := journalRecord("a", at), journalRecord("b", at)
	if err := errors.Join(j.BeginFirewallAction(a), j.BeginFirewallAction(b)); err != nil {
		t.Fatal(err)
	}
	if err := j.db.Update(func(tx *bolt.Tx) error {
		order := tx.Bucket(journalOrder)
		return order.Put(journalOrderKey(a), order.Get(journalOrderKey(b)))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.LaterFirewallActions("a"); !errors.Is(err, errDamagedJournal) {
		t.Fatalf("a duplicate position hid a later decision: %v", err)
	}
}
