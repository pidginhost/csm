package store

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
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
	want := 0
	if pending {
		want = 1
	}
	if openErr != nil || dueErr != nil || len(open) != want || len(due) != want {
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
		o.CopyFirewall = live.SnapshotWithLedger
	})
	if open, err := live.OpenFirewallActions(); err != nil || len(open) != 1 {
		t.Fatalf("the export changed the live journal: %v, %v", open, err)
	}
	if err := live.Close(); err != nil {
		t.Fatal(err)
	}
	for name, archive := range map[string]string{"held open": held, "nobody holds it": exportHost(t, source)} {
		// Check the archive itself. Import also disarms older journals.
		copyDir := t.TempDir()
		if err := os.Mkdir(filepath.Join(copyDir, "firewall"), 0o700); err != nil {
			t.Fatal(err)
		}
		data := archiveEntryBytes(t, archive, stateEntryPrefix+FirewallJournalPath)
		if err := os.WriteFile(filepath.Join(copyDir, FirewallJournalPath), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := journalPhases(t, copyDir, false); len(got) != 3 || got["source-open"] != firewall.JournalSuperseded {
			t.Fatalf("%s archive: %v", name, got)
		}
		t.Run(name, func(t *testing.T) {
			target := journalHost(t, "target")
			if err := importHost(archive, target, "all"); err != nil {
				t.Fatal(err)
			}
			wantSourceJournal(t, target)
			other := journalHost(t, "target")
			if err := importHost(archive, other, "baseline"); err != nil {
				t.Fatal(err)
			}
			wantTargetJournal(t, other)
		})
	}
}

// Old archives have no journal. Keeping the target's beside another host's
// rows would offer undo for changes these rows never had.
func TestImportWithoutJournalStartsEmpty(t *testing.T) {
	source := closeLedger(t, restoreLedger(t, ledgerT0, false, "source"))
	archive := exportHost(t, source)
	target := journalHost(t, "target")
	if err := importHost(archive, target, "all"); err != nil {
		t.Fatal(err)
	}
	if got := journalPhases(t, target, false); len(got) != 0 {
		t.Fatalf("kept a stale journal: %v", got)
	}
	if _, fw := readStateFiles(t, target); string(fw) != "source" {
		t.Fatalf("firewall state %q", fw)
	}
}

// Before journal snapshots, the ordinary state walk could include a live
// database. A restore must not retry its actions or send its audits.
func TestImportDisarmsArchivedJournal(t *testing.T) {
	source := journalHost(t, "source")
	archive := exportHost(t, source)
	raw, err := os.ReadFile(filepath.Join(source, FirewallJournalPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"pending", raw},
		{"damaged", []byte("damaged")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := filepath.Join(t.TempDir(), "old.csmbak")
			rewriteArchive(t, archive, old, func(name string, data []byte) ([]byte, bool) {
				if name == stateEntryPrefix+FirewallJournalPath {
					return tc.data, true
				}
				return data, true
			})
			for _, only := range []string{"all", "baseline"} {
				target := journalHost(t, "target")
				err := importHost(old, target, only)
				switch {
				case only == "baseline":
					if err != nil {
						t.Fatal(err)
					}
					wantTargetJournal(t, target)
				case tc.name == "damaged":
					if !errors.Is(err, ErrCorruptArchive) {
						t.Errorf("%s accepted a damaged journal: %v", only, err)
					}
					wantTargetJournal(t, target)
				default:
					if err != nil {
						t.Fatal(err)
					}
					wantSourceJournal(t, target)
				}
			}
		})
	}
}

func TestImportJournalRejectsLinkedFirewallDirectory(t *testing.T) {
	source := journalHost(t, "source")
	current := exportHost(t, source)
	if err := os.Remove(filepath.Join(source, FirewallJournalPath)); err != nil {
		t.Fatal(err)
	}
	for _, archive := range []string{current, exportHost(t, source)} {
		other, target := journalHost(t, "target"), t.TempDir()
		if err := os.Symlink(filepath.Join(other, "firewall"), filepath.Join(target, "firewall")); err != nil {
			t.Fatal(err)
		}
		if err := importHost(archive, target, "all"); err == nil {
			t.Error("followed a linked directory to replace the firewall state or remove its journal")
		}
		wantTargetJournal(t, other)
	}
}

// In older backups a rule cache pointing into state could also bring
// the raw journal. Only the two canonical state entries may supply it.
func TestImportJournalIgnoresAliasedDestinations(t *testing.T) {
	dir := journalHost(t, "source")
	raw, err := os.ReadFile(filepath.Join(dir, FirewallJournalPath))
	if err != nil {
		t.Fatal(err)
	}
	rules := t.TempDir()
	for name, data := range map[string][]byte{"state.json": savedRowsNamed("other"), FirewallJournalName: raw, "other": []byte("keep")} {
		if err := os.WriteFile(filepath.Join(rules, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, withState := range []bool{true, false} {
		if !withState {
			if err := os.Remove(filepath.Join(dir, "firewall", "state.json")); err != nil {
				t.Fatal(err)
			}
		}
		archive := exportHost(t, dir, func(o *ExportOptions) { o.RulesPath = rules })
		target := journalHost(t, "target")
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(filepath.Join(target, "firewall"), alias); err != nil {
			t.Fatal(err)
		}
		res, importErr := Import(ImportOptions{SrcPath: archive, StatePath: target, RulesPath: alias, CurrentPlatform: defaultPlatform()})
		if importErr != nil {
			t.Fatal(importErr)
		}
		if withState {
			wantSourceJournal(t, target)
		} else {
			wantTargetJournal(t, target)
		}
		if got, readErr := os.ReadFile(filepath.Join(alias, "other")); readErr != nil || string(got) != "keep" || res.RulesFiles != 1 {
			t.Errorf("restored %d rule files, other = %q, %v", res.RulesFiles, got, readErr)
		}
	}
}

func TestImportRejectsAmbiguousJournalBeforeReplacement(t *testing.T) {
	source := journalHost(t, "source")
	archive := exportHost(t, source)
	const entry = stateEntryPrefix + FirewallJournalPath
	duplicate := filepath.Join(t.TempDir(), "duplicate.csmbak")
	rewriteArchiveAppendingFile(t, archive, duplicate, entry, archiveEntryBytes(t, archive, entry))
	target := journalHost(t, "target")
	if err := importHost(duplicate, target, "all"); !errors.Is(err, ErrCorruptArchive) {
		t.Errorf("duplicate journal entry: %v", err)
	}
	wantTargetJournal(t, target)

	bare := exportHost(t, closeLedger(t, restoreLedger(t, ledgerT0, false, "")))
	nested := filepath.Join(t.TempDir(), "nested.csmbak")
	rewriteArchiveAppendingFile(t, bare, nested, entry+"/child", []byte("invalid"))
	dest := t.TempDir()
	if err := importHost(nested, dest, "all"); !errors.Is(err, ErrCorruptArchive) {
		t.Errorf("journal used as a directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, FirewallJournalPath)); !os.IsNotExist(err) {
		t.Fatalf("import without firewall state created a journal path: %v", err)
	}
	for _, ignored := range []string{duplicate, nested} {
		if err := importHost(ignored, target, "baseline"); err != nil {
			t.Errorf("baseline import checked ignored files: %v", err)
		}
		wantTargetJournal(t, target)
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
		"all": {bare, "all"}, "baseline": {bare, "baseline"}, "baseline with rows": {archive, "baseline"},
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
	for name, source := range map[string]string{
		"replace": journalHost(t, "source"),
		"remove":  closeLedger(t, restoreLedger(t, ledgerT0, false, "source")),
	} {
		archive := exportHost(t, source)
		for _, only := range []string{"all"} {
			t.Run(name+" "+only, func(t *testing.T) {
				target := closeLedger(t, restoreLedger(t, ledgerT0.Add(time.Hour), true, "target"))
				if err := os.Rename(filepath.Join(journalHost(t, "target"), FirewallJournalPath), filepath.Join(target, FirewallJournalPath)); err != nil {
					t.Fatal(err)
				}
				if err := importHost(archive, target, only); !errors.Is(err, ErrLedgerBehind) {
					t.Fatalf("%s: %v", only, err)
				}
				wantTargetJournal(t, target)
			})
		}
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
	for _, failure := range []error{syscall.ENOSPC, errors.Join(errDamagedJournal, syscall.ENOSPC)} {
		dst := filepath.Join(t.TempDir(), "snapshot.csmbak")
		_, err = db.Export(ExportOptions{StatePath: source, DstPath: dst, Manifest: defaultManifest(), CopyFirewall: func(dir string, _ func() error) error {
			return errors.Join(os.WriteFile(filepath.Join(dir, FirewallJournalName), []byte("partial"), 0o600), failure)
		}})
		if left, readErr := os.ReadDir(filepath.Dir(dst)); !errors.Is(err, syscall.ENOSPC) || readErr != nil || len(left) != 0 {
			t.Fatalf("export error %v, left %v, %v", err, left, readErr)
		}
	}
}

func TestExportDamagedOpenJournal(t *testing.T) {
	source := journalHost(t, "source")
	live := openTestJournal(t, filepath.Join(source, "firewall"))
	if err := live.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(journalOrder) }); err != nil {
		t.Fatal(err)
	}
	archive := exportHost(t, source, func(o *ExportOptions) {
		o.CopyFirewall = live.SnapshotWithLedger
	})
	names := archiveEntryNames(t, archive)
	if names[stateEntryPrefix+FirewallJournalPath] || !names["state/firewall/state.json"] {
		t.Fatalf("export with damaged journal: %v", names)
	}
}

func TestExportJournalHonorsSourceFilterAndAliases(t *testing.T) {
	source := journalHost(t, "source")
	original, err := os.Stat(filepath.Join(source, FirewallJournalPath))
	if err != nil {
		t.Fatal(err)
	}
	aliases := t.TempDir()
	state, rules := filepath.Join(aliases, "state"), filepath.Join(aliases, "rules")
	if err := errors.Join(os.Symlink(source, state), os.Symlink(filepath.Join(source, "firewall"), rules)); err != nil {
		t.Fatal(err)
	}
	for _, filter := range []string{"none", "identity", "path"} {
		archive := exportHost(t, state, func(o *ExportOptions) {
			o.RulesPath = rules
			switch filter {
			case "identity":
				o.IncludeFile = func(_ string, info os.FileInfo) bool { return !os.SameFile(info, original) }
			case "path":
				o.IncludeFile = func(path string, _ os.FileInfo) bool { return path != filepath.Join(source, FirewallJournalPath) }
			}
		})
		names := archiveEntryNames(t, archive)
		if names[stateEntryPrefix+FirewallJournalPath] != (filter == "none") || names[rulesEntryPrefix+FirewallJournalName] || !names["rules/state.json"] {
			t.Errorf("filter = %s, exported %v", filter, names)
		}
	}
}

// The daemon can first attach its journal after the export inspects state.
// The rule cache can reach the same directory through a different root.
func TestExportJournalAppearsDuringExport(t *testing.T) {
	dir := closeLedger(t, restoreLedger(t, ledgerT0, false, "source"))
	rules := filepath.Join(t.TempDir(), "rules")
	if err := os.Symlink(filepath.Join(dir, "firewall"), rules); err != nil {
		t.Fatal(err)
	}
	archive := exportHost(t, dir, func(o *ExportOptions) {
		o.RulesPath = rules
		o.CopyFirewall = func(out string, pin func() error) error {
			live := openTestJournal(t, filepath.Join(dir, "firewall"))
			if err := live.BeginFirewallAction(journalRecord("open", time.Now())); err != nil {
				t.Fatal(err)
			}
			return live.SnapshotWithLedger(out, pin)
		}
	})
	names := archiveEntryNames(t, archive)
	if !names[journalEntry] || names[rulesEntryPrefix+FirewallJournalName] {
		t.Fatalf("journal added during export: %v", names)
	}
}

func TestExportJournalAliasCheckFailure(t *testing.T) {
	dir := closeLedger(t, restoreLedger(t, ledgerT0, false, "source"))
	rules := t.TempDir()
	if err := os.WriteFile(filepath.Join(rules, FirewallJournalName), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	out := t.TempDir()
	_, err = db.Export(ExportOptions{
		StatePath: dir, RulesPath: rules, DstPath: filepath.Join(out, "backup"),
		CopyFirewall: func(string, func() error) error {
			// A later lookup cannot tell whether the rule file is the journal.
			return os.Symlink(FirewallJournalName, filepath.Join(dir, FirewallJournalPath))
		},
	})
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("export ignored a failed journal lookup: %v", err)
	}
	if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
		t.Fatalf("failed export left files: %v, %v", left, err)
	}
}

func TestExportRejectsBrokenJournalCopy(t *testing.T) {
	dir := journalHost(t, "source")
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	out := t.TempDir()
	_, err = db.Export(ExportOptions{
		StatePath: dir,
		DstPath:   filepath.Join(out, "backup"),
		CopyFirewall: func(out string, _ func() error) error {
			writeTornBoltFile(t, filepath.Join(out, FirewallJournalName))
			return nil
		},
	})
	if err == nil {
		t.Fatal("an unreadable copy of a good journal was silently dropped")
	}
	if files, err := os.ReadDir(out); err != nil || len(files) != 0 {
		t.Fatalf("failed export left files: %v, %v", files, err)
	}
}

func TestArchiveSkipsInterruptedJournalCopies(t *testing.T) {
	dir := journalHost(t, "source")
	raw, err := os.ReadFile(filepath.Join(dir, FirewallJournalPath))
	if err != nil {
		t.Fatal(err)
	}
	files := []string{
		".csm-journal-" + rand.Text(),
		".csm-backup-123.tmp.journal",
		"csm-export-bbolt-123.snap.journal",
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(dir, "firewall", file), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := archiveEntryNames(t, exportHost(t, dir))
	for _, file := range files {
		if names["state/firewall/"+file] {
			t.Errorf("archive contains interrupted journal copy %q", file)
		}
	}
}

func TestExportCannotOverwriteJournal(t *testing.T) {
	dir := journalHost(t, "source")
	path := filepath.Join(dir, FirewallJournalPath)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "output")
	if err = os.Symlink(filepath.Dir(path), alias); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Export(ExportOptions{StatePath: dir, DstPath: filepath.Join(alias, FirewallJournalName)}); err == nil {
		t.Error("allowed export onto the journal")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("export changed the source journal: %v", err)
	}
}

func TestExportJournalSnapshotCollision(t *testing.T) {
	dir := journalHost(t, "source")
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_, err = db.Export(ExportOptions{
		StatePath: dir,
		DstPath:   filepath.Join(t.TempDir(), "backup"),
		CopyFirewall: func(out string, _ func() error) error {
			if writeErr := os.WriteFile(filepath.Join(out, FirewallJournalName), []byte("prior"), 0o600); writeErr != nil {
				return writeErr
			}
			return CopyFirewallFiles(dir, out)
		},
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("snapshot collision: %v", err)
	}
}

func TestCopyFirewallJournalReadOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"read only", 0o400},
		{"loose permissions", 0o640},
		{"unsynced freelist", 0o600},
		{"empty file", 0o600},
		{"empty database", 0o600},
		{"damaged", 0o640},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := journalHost(t, "source")
			src := filepath.Join(dir, FirewallJournalPath)
			wantCopy := true
			switch tc.name {
			case "unsynced freelist":
				j := openTestJournal(t, filepath.Dir(src))
				j.db.NoFreelistSync = true
				if err := errors.Join(j.BeginFirewallAction(journalRecord("extra", time.Now())), j.Close()); err != nil {
					t.Fatal(err)
				}
			case "empty file", "empty database", "damaged":
				wantCopy = false
				if err := os.Truncate(src, 0); err != nil {
					t.Fatal(err)
				}
				switch tc.name {
				case "empty database":
					db, err := bolt.Open(src, 0o600, nil)
					if err != nil {
						t.Fatal(err)
					}
					if err = db.Close(); err != nil {
						t.Fatal(err)
					}
				case "damaged":
					if err := os.WriteFile(src, []byte("damaged"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := os.Chmod(src, tc.mode); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			aliases, dest := t.TempDir(), t.TempDir()
			stateLink, outLink := filepath.Join(aliases, "state"), filepath.Join(aliases, "output")
			if err = errors.Join(os.Symlink(dir, stateLink), os.Symlink(dest, outLink)); err != nil {
				t.Fatal(err)
			}
			if err = CopyFirewallFiles(stateLink, outLink); err != nil {
				t.Error(err)
			}
			_, statErr := os.Stat(filepath.Join(dest, FirewallJournalName))
			ok := statErr == nil
			if ok != wantCopy {
				t.Errorf("copied = %t, want %t", ok, wantCopy)
			}
			if after, err := os.ReadFile(src); err != nil || !bytes.Equal(before, after) {
				t.Errorf("backup changed the journal contents: %v", err)
			}
			if info, err := os.Stat(src); err != nil || info.Mode().Perm() != tc.mode {
				t.Errorf("backup changed the journal mode: %v, %v", info, err)
			}
			if !wantCopy {
				if names := dirNames(t, dest); !slices.Equal(names, []string{"state.json"}) {
					t.Errorf("copied %v, want the rows alone", names)
				}
			} else if ok {
				j := openTestJournal(t, dest)
				if rec, err := j.FirewallActionRecord("source-open"); err != nil || rec.Phase != firewall.JournalSuperseded || rec.AuditPending {
					t.Errorf("copied action = %+v, %v", rec, err)
				}
			}
		})
	}
}

func TestCopyFirewallJournalMissingLinkedOrLocked(t *testing.T) {
	out := t.TempDir()
	source := t.TempDir()
	if err := CopyFirewallFiles(source, out); err != nil {
		t.Fatalf("absent journal: %v", err)
	}
	if files, err := os.ReadDir(source); err != nil || len(files) != 0 {
		t.Fatalf("copy created state: %v, %v", files, err)
	}
	other := journalHost(t, "other")
	if err := os.Symlink(filepath.Join(other, "firewall"), filepath.Join(source, "firewall")); err != nil {
		t.Fatal(err)
	}
	if err := CopyFirewallFiles(source, out); err == nil {
		t.Fatal("followed a linked firewall directory")
	}
	openTestJournal(t, filepath.Join(other, "firewall"))
	if err := CopyFirewallFiles(other, out); !errors.Is(err, bolterrors.ErrTimeout) {
		t.Fatalf("held journal: %v", err)
	}
	if files, err := os.ReadDir(out); err != nil || len(files) != 0 {
		t.Fatalf("failed copy left files: %v, %v", files, err)
	}
}

func openStateLedger(t *testing.T, dir string) *DB {
	t.Helper()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// settledHost is a stopped host whose rows were saved by this version.
func settledHost(t *testing.T, name string) string {
	t.Helper()
	dir := closeLedger(t, restoreLedger(t, ledgerT0, false, name))
	db, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SaveLeaseCheckpoint(firewall.LeaseCheckpoint{Lease: ledgerT0, BootID: name}); err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(db.RefreshCopy(), db.Close()); err != nil {
		t.Fatal(err)
	}
	return dir
}

// wantHost starts from the files in dir and checks rows, clock and ledger.
func wantHost(t *testing.T, dir, rows, clock string) {
	t.Helper()
	db, settled, err := OpenFirewall(dir, noMark)
	if err != nil || len(settled.SetAside) != 0 || settled.StartedEmpty || settled.Warning != "" {
		t.Fatalf("%s: start = %+v, %v", rows, settled, err)
	}
	defer func() { _ = db.Close() }()
	state, _, err := db.ReadFirewallState()
	if err != nil || len(state.Blocked) != 1 || state.Blocked[0].Reason != rows {
		t.Fatalf("rows = %+v, %v; want %s", state.Blocked, err, rows)
	}
	ck, err := db.ReadLeaseCheckpoint()
	if err != nil || ck == nil || ck.BootID != clock {
		t.Fatalf("clock = %+v, %v; want %q", ck, err, clock)
	}
}

// The rows of an archive made after a downgrade are in state.json: the older
// version left the database behind.
func TestImportPrefersRowsOfAnOlderVersion(t *testing.T) {
	source := settledHost(t, "outdated")
	if err := os.WriteFile(filepath.Join(source, firewallStatePath), savedRowsNamed("newer"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := settledHost(t, "target")
	if err := importHost(exportHost(t, source), target, "all"); err != nil {
		t.Fatal(err)
	}
	wantHost(t, target, "newer", "outdated")
}

// Damage in an archive is found before a live file changes.
func TestImportRefusesDamagedRows(t *testing.T) {
	archive := exportHost(t, settledHost(t, "source"))
	for name, damage := range map[string]map[string][]byte{
		"database":            {journalEntry: make([]byte, 8192)},
		"copy":                {firewallStateEntry: []byte("{broken")},
		"copy without a base": {firewallStateEntry: []byte("{broken"), journalEntry: nil},
	} {
		t.Run(name, func(t *testing.T) {
			bad := filepath.Join(t.TempDir(), "bad.csmbak")
			rewriteArchive(t, archive, bad, func(entry string, data []byte) ([]byte, bool) {
				if replaced, ok := damage[entry]; ok {
					return replaced, replaced != nil
				}
				return data, true
			})
			target := settledHost(t, "target")
			before := treeOf(t, target)
			if err := importHost(bad, target, "all"); !errors.Is(err, ErrCorruptArchive) {
				t.Errorf("import = %v", err)
			}
			if !sameTree(before, treeOf(t, target)) {
				t.Fatal("a refused import changed the target")
			}
		})
	}
}

// Whatever step an import is killed at, the next holder of the state lock
// finds the ledger, the rows, the copies and the clock of one archive.
func TestImportFinishesAfterAKill(t *testing.T) {
	source := settledHost(t, "source")
	db := openStateLedger(t, source)
	if err := db.SetMetaString("origin", "source"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	archive := exportHost(t, source)
	target := settledHost(t, "target")
	putTree(t, target, map[string]string{"firewall/clock_reset.json": "{}", "firewall/confirm_pending": "x", "firewall/rollback.nft.state.json": "{}"})
	var killed []string
	replaceListStep = func() {
		at := filepath.Join(t.TempDir(), "state")
		if err := os.CopyFS(at, os.DirFS(target)); err != nil {
			t.Fatal(err)
		}
		killed = append(killed, at)
	}
	t.Cleanup(func() { replaceListStep = nil })
	if err := importHost(archive, target, "all"); err != nil {
		t.Fatal(err)
	}
	replaceListStep = nil
	if len(killed) < 8 {
		t.Fatalf("only %d steps", len(killed))
	}
	for _, at := range append(killed, target) {
		// The list has full paths.
		list, err := os.ReadFile(filepath.Join(at, replaceListName))
		if err == nil {
			err = os.WriteFile(filepath.Join(at, replaceListName), bytes.ReplaceAll(list, []byte(target), []byte(at)), 0o600)
		} else if at == target {
			err = nil
		}
		if err = errors.Join(err, FinishReplaceList(at)); err != nil {
			t.Fatal(err)
		}
		wantHost(t, at, "source", "source")
		restored := openStateLedger(t, at)
		if origin, metaErr := restored.ReadMetaString("origin"); metaErr != nil || origin != "source" {
			t.Fatalf("ledger of %q, %v", origin, metaErr)
		}
		for _, name := range dirNames(t, filepath.Join(at, "firewall")) {
			if !slices.Contains(FirewallFiles, name) {
				t.Errorf("left %s", name)
			}
		}
	}
}

// A failure before the list is saved leaves the host as it was.
func TestImportFailsWholeBeforeTheList(t *testing.T) {
	archive := exportHost(t, settledHost(t, "source"))
	target := settledHost(t, "target")
	if err := os.Mkdir(filepath.Join(target, replaceListName), 0o700); err != nil {
		t.Fatal(err)
	}
	before := treeOf(t, target)
	if err := importHost(archive, target, "all"); err == nil {
		t.Fatal("import without a list succeeded")
	}
	if after := treeOf(t, target); !sameTree(before, after) {
		t.Fatalf("before %v\nafter %v", before, after)
	}
}

// A file edited under a running daemon is not what the daemon has saved.
func TestLiveExportIgnoresAnEditedCopy(t *testing.T) {
	source := settledHost(t, "saved")
	live, _, err := OpenFirewall(source, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	if err = os.WriteFile(filepath.Join(source, firewallStatePath), savedRowsNamed("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := settledHost(t, "target")
	if err = importHost(exportHost(t, source, func(o *ExportOptions) { o.CopyFirewall = live.SnapshotWithLedger }), target, "all"); err != nil {
		t.Fatal(err)
	}
	wantHost(t, target, "saved", "saved")
}

// A copy that is being written has a temporary name for a moment, and one
// that a crash left is only half of a file.
func TestExportLeavesOutUnfinishedFiles(t *testing.T) {
	source := settledHost(t, "source")
	putTree(t, source, map[string]string{"firewall/.state.json.123.tmp": "{", "firewall/lease.json.tmp": "{", ".state.json.45.tmp": "{", "kept.tmp": "x"})
	target := settledHost(t, "target")
	if err := importHost(exportHost(t, source), target, "all"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"firewall/.state.json.123.tmp": false, "firewall/lease.json.tmp": false, ".state.json.45.tmp": false, "kept.tmp": true} {
		if _, err := os.Stat(filepath.Join(target, name)); (err == nil) != want {
			t.Errorf("%s: %v, want present %v", name, err, want)
		}
	}
}

func TestExportRefusesStaleCopiesAfterLiveSnapshotDamage(t *testing.T) {
	for _, fault := range []string{"history", "page", "page during a save"} {
		t.Run(fault, func(t *testing.T) {
			dir := settledHost(t, "before")
			main := openStateLedger(t, dir)
			fw, _, err := OpenFirewall(dir, noMark)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fw.Close() }()
			firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return syscall.ENOSPC }
			t.Cleanup(func() { firewallCopyWrite = nil })
			settleHost{path: dir}.save(t, fw, oneBlock("after"))
			firewallCopyWrite = nil
			if fault == "history" {
				if err = fw.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(journalOrder) }); err != nil {
					t.Fatal(err)
				}
			} else {
				// Damage a page the writer already loaded and the snapshot must validate.
				file, openErr := os.OpenFile(filepath.Join(dir, FirewallJournalPath), os.O_RDWR, 0)
				if openErr != nil {
					t.Fatal(openErr)
				}
				defer func() { _ = file.Close() }()
				info, statErr := file.Stat()
				if statErr != nil {
					t.Fatal(statErr)
				}
				meta, readErr := latestSnapshotMeta(file, info.Size())
				if readErr != nil || meta.freelist >= meta.pages {
					t.Fatalf("no freelist: %+v, %v", meta, readErr)
				}
				if _, err = file.WriteAt(make([]byte, meta.pageSize), int64(meta.freelist)*meta.pageSize); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "page during a save" {
				// commitRowsLocked invalidates this cache before its write.
				fw.rows.Store(nil)
			}
			archive := filepath.Join(t.TempDir(), "backup")
			_, err = main.Export(ExportOptions{StatePath: dir, DstPath: archive, CopyFirewall: fw.SnapshotWithLedger})
			if _, statErr := os.Stat(archive); !errors.Is(err, errDamagedJournal) || !os.IsNotExist(statErr) {
				t.Fatalf("export fell back to the stale list: %v, archive: %v", err, statErr)
			}
		})
	}
}
