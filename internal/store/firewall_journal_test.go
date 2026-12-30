package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

func openTestJournal(t *testing.T, dir string) *FirewallJournal {
	t.Helper()
	j, aside, err := OpenFirewallJournal(dir)
	if err != nil || aside != "" {
		t.Fatalf("open: aside %q, err %v", aside, err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func journalRecord(id string, at time.Time) firewall.JournalRecord {
	return firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: id, Operation: "block", Target: "192.0.2.1", Actor: "cli", Reason: "test"},
		After: firewall.JournalRows{Blocked: []firewall.BlockedEntry{{
			IP: "192.0.2.1", Reason: "test", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}}},
		Phase: firewall.JournalPlanned, CreatedAt: at, UpdatedAt: at, Version: 1,
	}
}

func finishJournal(t *testing.T, j *FirewallJournal, id, phase string, at time.Time) firewall.JournalRecord {
	t.Helper()
	rec, err := j.FinishFirewallAction(id, phase, "done", at)
	if err != nil {
		t.Fatalf("finish %s: %v", id, err)
	}
	return rec
}

func TestFirewallJournalRoundTrip(t *testing.T) {
	dir, at := t.TempDir(), time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	j := openTestJournal(t, dir)
	want := journalRecord("a", at)
	if err := j.BeginFirewallAction(want); err != nil {
		t.Fatal(err)
	}
	if open, err := j.OpenFirewallActions(); err != nil || len(open) != 1 || !reflect.DeepEqual(open[0], want) {
		t.Fatalf("open = %+v, %v", open, err)
	}
	finishJournal(t, j, "a", firewall.JournalApplied, at.Add(time.Second))
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, FirewallJournalName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file: %v, %v", info, err)
	}

	j = openTestJournal(t, dir)
	want.Phase, want.Detail, want.Version, want.AuditPending = firewall.JournalApplied, "done", 2, true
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
		if _, err := j.FinishFirewallAction(end, firewall.JournalFailed, "", at); err == nil {
			t.Fatalf("a closed %s record changed", end)
		}
	}
	if err := j.BeginFirewallAction(journalRecord("p", at)); err != nil {
		t.Fatal(err)
	}
	if _, err := j.FinishFirewallAction("p", firewall.JournalPlanned, "", at); err == nil {
		t.Fatal("planned was accepted as an outcome")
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

func TestFirewallJournalSetsUnreadableFileAside(t *testing.T) {
	garbage := bytes.Repeat([]byte("not a database\n"), 4096)
	badRecord := func(t *testing.T, path string) {
		db, err := bolt.Open(path, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Update(func(tx *bolt.Tx) error {
			b, err := tx.CreateBucket([]byte("actions"))
			if err != nil {
				return err
			}
			return b.Put([]byte("a"), []byte("{"))
		}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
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
			dir := t.TempDir()
			path := filepath.Join(dir, FirewallJournalName)
			damage(t, path)
			was, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			j, aside, err := OpenFirewallJournal(dir)
			if err != nil || aside == "" {
				t.Fatalf("aside %q, err %v", aside, err)
			}
			defer func() { _ = j.Close() }()
			if kept, err := os.ReadFile(aside); err != nil || !bytes.Equal(kept, was) {
				t.Fatalf("the unreadable file was not kept: %v", err)
			}
			if err := j.BeginFirewallAction(journalRecord("a", time.Now())); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFirewallJournalLockedFileStays(t *testing.T) {
	dir := t.TempDir()
	openTestJournal(t, dir)
	j, aside, err := OpenFirewallJournal(dir)
	if err == nil || j != nil || aside != "" {
		t.Fatalf("second open: %v, %q, %v", j, aside, err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatalf("a file in use was moved: %v", files)
	}
}

func TestFirewallJournalSweepKeepsOpenAndUndelivered(t *testing.T) {
	j, at := openTestJournal(t, t.TempDir()), time.Now().Add(-48*time.Hour)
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
	if err := j.SnapshotTo(path); err != nil {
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
