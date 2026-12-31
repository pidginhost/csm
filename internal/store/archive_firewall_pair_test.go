package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// Whatever is saved while an export runs, the archive holds the rows, the
// copies and the history of one moment.
func TestExportDuringChangesIsOneMoment(t *testing.T) {
	dir := closeLedger(t, restoreLedger(t, ledgerT0, false, "source"))
	j, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	j.db.NoSync = true // a power cut is not the subject
	save := func(n int) error {
		id := fmt.Sprintf("change-%04d", n)
		if beginErr := j.BeginFirewallAction(journalRecord(id, ledgerT0.Add(time.Duration(n)*time.Second))); beginErr != nil {
			return beginErr
		}
		_, revision, readErr := j.ReadFirewallState()
		if readErr != nil {
			return readErr
		}
		if _, saveErr := j.ReplaceFirewallState(revision, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.60", Reason: id}}}); saveErr != nil {
			return saveErr
		}
		_, finishErr := j.FinishFirewallAction(id, firewall.JournalApplied, "done", ledgerT0.Add(time.Duration(n)*time.Second), nil)
		return finishErr
	}
	if err = save(0); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for n := 1; n < 1000; n++ {
			if saveErr := save(n); saveErr != nil {
				done <- saveErr
				return
			}
		}
		done <- nil
	}()
	seen := map[string]bool{}
	for running := true; running; {
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
		}
		archive := exportHost(t, dir, func(o *ExportOptions) { o.CopyFirewall = j.SnapshotWithLedger })
		out := t.TempDir()
		if err = os.Mkdir(filepath.Join(out, "firewall"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{FirewallJournalName, firewallStateCopy} {
			if err = os.WriteFile(filepath.Join(out, "firewall", name), archiveEntryBytes(t, archive, "state/firewall/"+name), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, copied := readStateFiles(t, out)
		data, readErr := os.ReadFile(filepath.Join(out, firewallStatePath))
		_, stamp, decodeErr := firewall.DecodeStateFile(data)
		db := openTestJournal(t, filepath.Join(out, "firewall"))
		rows, revision, rowsErr := db.ReadFirewallState()
		if err = errors.Join(readErr, decodeErr, rowsErr); err != nil {
			t.Fatal(err)
		}
		name := rows.Blocked[0].Reason
		if string(copied) != name || stamp == nil || stamp.Revision != revision || stamp.Store != db.StoreID() {
			t.Fatalf("copy %q at %+v beside rows %q at %d", copied, stamp, name, revision)
		}
		// The change of these rows was begun, and no later one was settled.
		if rec, recErr := db.FirewallActionRecord(name); recErr != nil || rec.Phase == firewall.JournalPlanned {
			t.Fatalf("history of %s = %+v, %v", name, rec, recErr)
		}
		seen[name] = true
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) < 3 {
		t.Fatalf("only %d moments were exported", len(seen))
	}
}

func TestExportCannotReplaceFirewallState(t *testing.T) {
	dir := journalHost(t, "target")
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	alias := filepath.Join(t.TempDir(), "output")
	if err = os.Symlink(filepath.Join(dir, "firewall"), alias); err != nil {
		t.Fatal(err)
	}
	_, err = db.Export(ExportOptions{StatePath: dir, DstPath: filepath.Join(alias, "state.json")})
	if err == nil {
		t.Fatal("allowed export onto the firewall state")
	}
	wantTargetJournal(t, dir)
}

func TestImportFirewallJournalDestinationFailure(t *testing.T) {
	for name, source := range map[string]string{
		"replace": journalHost(t, "source"),
		"remove":  closeLedger(t, restoreLedger(t, ledgerT0, false, "source")),
	} {
		archive := exportHost(t, source)
		for _, only := range []string{"all"} {
			t.Run(name+" "+only, func(t *testing.T) {
				target := closeLedger(t, restoreLedger(t, ledgerT0, false, "target"))
				path := filepath.Join(target, FirewallJournalPath)
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := importHost(archive, target, only); err == nil {
					t.Fatal("import replaced a directory")
				}
				if info, err := os.Stat(path); err != nil || !info.IsDir() {
					t.Fatalf("journal destination changed: %v, %v", info, err)
				}
				if _, state := readStateFiles(t, target); string(state) != "target" {
					t.Fatalf("failed import changed the saved rows to %q", state)
				}
			})
		}
	}
}
