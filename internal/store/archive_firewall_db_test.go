package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// journalHost is a stopped host whose journal holds a settled action, one
// whose audit is due and an open one, all with the given ID prefix.
func journalHost(t *testing.T, prefix string) (dir string) {
	t.Helper()
	dir = closeLedger(t, restoreLedger(t, ledgerT0, false, prefix))
	j := openTestJournal(t, filepath.Join(dir, "firewall"))
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i, id := range []string{"settled", "due", "open"} {
		if err := j.BeginFirewallAction(journalRecord(prefix+"-"+id, at.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	done := finishJournal(t, j, prefix+"-settled", firewall.JournalApplied, at.Add(time.Minute))
	finishJournal(t, j, prefix+"-due", firewall.JournalApplied, at.Add(time.Minute))
	if err := errors.Join(j.AckFirewallAudit(prefix+"-settled", done.Version), j.Close()); err != nil {
		t.Fatal(err)
	}
	return dir
}

func exportHost(t *testing.T, dir string, edit ...func(*ExportOptions)) string {
	t.Helper()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	opts := ExportOptions{StatePath: dir, DstPath: filepath.Join(t.TempDir(), "snapshot.csmbak"), Manifest: defaultManifest()}
	for _, change := range edit {
		change(&opts)
	}
	if _, err = db.Export(opts); err != nil {
		t.Fatal(err)
	}
	left, err := os.ReadDir(filepath.Dir(opts.DstPath))
	if err != nil || len(left) != 2 {
		t.Fatalf("export left %v beside the archive, %v", left, err)
	}
	return opts.DstPath
}

func importHost(archive, dir, only string) error {
	_, err := Import(ImportOptions{SrcPath: archive, StatePath: dir, Only: only, CurrentPlatform: defaultPlatform()})
	return err
}

// journalPhases reads every action in dir's journal. Nothing may be open or
// wait for its audit unless pending is set.
func journalPhases(t *testing.T, dir string, pending bool) map[string]string {
	t.Helper()
	j := openTestJournal(t, filepath.Join(dir, "firewall"))
	defer func() { _ = j.Close() }()
	open, openErr := j.OpenFirewallActions()
	due, dueErr := j.UndeliveredFirewallActions()
	if openErr != nil || dueErr != nil || (len(open)+len(due) > 0) != pending {
		t.Fatalf("%d open, %d due, %v, %v", len(open), len(due), openErr, dueErr)
	}
	out := map[string]string{}
	for _, prefix := range []string{"source", "target"} {
		for _, id := range []string{"settled", "due", "open"} {
			if rec, err := j.FirewallActionRecord(prefix + "-" + id); err == nil {
				out[rec.Request.ID] = rec.Phase
			} else if !errors.Is(err, firewall.ErrActionMissing) {
				t.Fatal(err)
			}
		}
	}
	return out
}

func wantSourceJournal(t *testing.T, dir string) {
	t.Helper()
	got := journalPhases(t, dir, false)
	if len(got) != 3 || got["source-settled"] != firewall.JournalApplied || got["source-due"] != firewall.JournalApplied || got["source-open"] != firewall.JournalSuperseded {
		t.Fatalf("restored journal %v", got)
	}
	if _, fw := readStateFiles(t, dir); string(fw) != "source" {
		t.Fatalf("firewall state %q", fw)
	}
}

func wantTargetJournal(t *testing.T, dir string) {
	t.Helper()
	got := journalPhases(t, dir, true)
	if len(got) != 3 || got["target-open"] != firewall.JournalPlanned {
		t.Fatalf("journal %v, want the target's", got)
	}
	if _, fw := readStateFiles(t, dir); string(fw) != "target" {
		t.Fatalf("firewall state %q, want the target's", fw)
	}
}

// The archive holds a consistent copy with nothing left to resume, whether
// the caller keeps the journal open or nobody does.
func TestArchiveHasJournalSnapshot(t *testing.T) {
	source := journalHost(t, "source")
	live := openTestJournal(t, filepath.Join(source, "firewall"))
	held := exportHost(t, source, func(o *ExportOptions) {
		o.CopyJournal = func(path string) (bool, error) { return true, live.SnapshotTo(path) }
	})
	if open, err := live.OpenFirewallActions(); err != nil || len(open) != 1 {
		t.Fatalf("the export changed the live journal: %v, %v", open, err)
	}
	if err := live.Close(); err != nil {
		t.Fatal(err)
	}
	for name, archive := range map[string]string{"held open": held, "nobody holds it": exportHost(t, source)} {
		for _, only := range []string{"all", "baseline"} {
			t.Run(name+" "+only, func(t *testing.T) {
				target := journalHost(t, "target")
				if err := importHost(archive, target, only); err != nil {
					t.Fatal(err)
				}
				wantSourceJournal(t, target)
			})
		}
	}
}

// Old archives have no journal. Keeping the target's beside another host's
// rows would offer undo for changes these rows never had.
func TestImportWithoutJournalStartsEmpty(t *testing.T) {
	source := closeLedger(t, restoreLedger(t, ledgerT0, false, "source"))
	target := journalHost(t, "target")
	if err := importHost(exportHost(t, source), target, "all"); err != nil {
		t.Fatal(err)
	}
	if got := journalPhases(t, target, false); len(got) != 0 {
		t.Fatalf("journal %v, want an empty one", got)
	}
}

// The journal moves with state.json or not at all.
func TestImportKeepsJournalWithoutFirewallState(t *testing.T) {
	source := journalHost(t, "source")
	archive := exportHost(t, source)
	if err := os.Remove(filepath.Join(source, "firewall", "state.json")); err != nil {
		t.Fatal(err)
	}
	bare := exportHost(t, source)
	for name, tc := range map[string]struct{ archive, only string }{
		"firewall buckets": {archive, "firewall"}, "all": {bare, "all"}, "baseline": {bare, "baseline"},
	} {
		t.Run(name, func(t *testing.T) {
			target := journalHost(t, "target")
			if err := importHost(tc.archive, target, tc.only); err != nil {
				t.Fatal(err)
			}
			wantTargetJournal(t, target)
		})
	}
}

func TestImportRefusalKeepsBothFiles(t *testing.T) {
	archive := exportHost(t, journalHost(t, "source"))
	for _, only := range []string{"all", "baseline"} {
		target := closeLedger(t, restoreLedger(t, ledgerT0.Add(time.Hour), true, "target"))
		if err := os.Rename(filepath.Join(journalHost(t, "target"), "firewall", FirewallJournalName), filepath.Join(target, "firewall", FirewallJournalName)); err != nil {
			t.Fatal(err)
		}
		if err := importHost(archive, target, only); !errors.Is(err, ErrLedgerBehind) {
			t.Fatalf("%s: %v", only, err)
		}
		wantTargetJournal(t, target)
	}
}

// A damaged history is not worth losing the backup for: the daemon starts
// an empty one over it anyway. A copy that fails for another reason is.
func TestExportJournalFaults(t *testing.T) {
	source := journalHost(t, "source")
	file := filepath.Join(source, "firewall", FirewallJournalName)
	if err := os.WriteFile(file, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	target := journalHost(t, "target")
	if err := importHost(exportHost(t, source), target, "all"); err != nil {
		t.Fatal(err)
	}
	if got := journalPhases(t, target, false); len(got) != 0 {
		t.Fatalf("journal %v, want an empty one", got)
	}
	if kept, err := os.ReadDir(filepath.Dir(file)); err != nil || len(kept) != 2 {
		t.Fatalf("the export changed the source: %v, %v", kept, err)
	}

	db, err := Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	full := errors.New("disk full")
	dst := filepath.Join(t.TempDir(), "snapshot.csmbak")
	_, err = db.Export(ExportOptions{StatePath: source, DstPath: dst, Manifest: defaultManifest(), CopyJournal: func(string) (bool, error) { return false, full }})
	if left, _ := os.ReadDir(filepath.Dir(dst)); !errors.Is(err, full) || len(left) != 0 {
		t.Fatalf("%v, left %v", err, left)
	}
}
