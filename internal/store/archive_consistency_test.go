package store

import (
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
)

func TestExportCapturesLedgerAndRowsAtOneInstant(t *testing.T) {
	dir := settledHost(t, "before")
	main := openStateLedger(t, dir)
	fw, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	archive := filepath.Join(t.TempDir(), "backup")
	changed := false
	_, err = main.Export(ExportOptions{
		StatePath: dir, DstPath: archive, CopyFirewall: fw.SnapshotWithLedger,
		IncludeFile: func(path string, _ os.FileInfo) bool {
			if path == filepath.Join(dir, FirewallJournalPath) && !changed {
				changed = true
				if setErr := main.SetMetaString("origin", "after"); setErr != nil {
					t.Fatal(setErr)
				}
				settleHost{path: dir}.save(t, fw, oneBlock("after"))
			}
			return true
		},
	})
	if err != nil || !changed {
		t.Fatalf("export = %v, change made = %t", err, changed)
	}
	dst := t.TempDir()
	if err := importHost(archive, dst, "all"); err != nil {
		t.Fatal(err)
	}
	wantHost(t, dst, "after", "before")
	if got, err := openStateLedger(t, dst).ReadMetaString("origin"); err != nil || got != "after" {
		t.Fatalf("new rows beside older ledger %q, %v", got, err)
	}
}

func TestImportRetainsTargetClockWhenArchiveHasNone(t *testing.T) {
	source := closeLedger(t, restoreLedger(t, ledgerT0, false, "archive"))
	for _, withDatabase := range []bool{false, true} {
		if withDatabase {
			db, _, err := OpenFirewall(source, noMark)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
		}
		archive := exportHost(t, source)
		target := settledHost(t, "target")
		// Its copy is behind. The newer target checkpoint is in the DB.
		clock := testClock(5)
		clock.BootID = "later"
		db, _, err := OpenFirewall(target, noMark)
		if err != nil {
			t.Fatal(err)
		}
		firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return syscall.ENOSPC }
		t.Cleanup(func() { firewallCopyWrite = nil })
		err = errors.Join(db.SaveLeaseCheckpoint(clock), db.Close())
		firewallCopyWrite = nil
		if err != nil {
			t.Fatal(err)
		}
		if err := importHost(archive, target, "all"); err != nil {
			t.Fatal(err)
		}
		if ck, stamp := readLeaseCopy(t, filepath.Join(target, "firewall")); stamp == nil || ck != clock {
			t.Errorf("older version would use %+v, %v", ck, stamp)
		}
		wantHost(t, target, "archive", "later")
	}
}

func TestImportRefusesDamagedClockBeforeReplacingFiles(t *testing.T) {
	for _, rows := range []bool{false, true} {
		source := closeLedger(t, restoreLedger(t, ledgerT0, false, ""))
		if rows {
			source = settledHost(t, "source")
		}
		archive := exportHost(t, source)
		bad := filepath.Join(t.TempDir(), "bad")
		const clock = "state/firewall/lease.json"
		if rows {
			rewriteArchive(t, archive, bad, func(name string, data []byte) ([]byte, bool) {
				if name == clock {
					return []byte("{"), true
				}
				return data, true
			})
		} else {
			rewriteArchiveAppendingFile(t, archive, bad, clock, []byte("{}"))
		}
		target := settledHost(t, "target")
		before := treeOf(t, target)
		if err := importHost(bad, target, "all"); !errors.Is(err, ErrCorruptArchive) || !sameTree(before, treeOf(t, target)) {
			t.Errorf("rows %v: damaged clock import = %v, target unchanged %v", rows, err, sameTree(before, treeOf(t, target)))
		}
	}
}

func TestStagedFirewallRequiresCurrentCopies(t *testing.T) {
	dir := settledHost(t, "source")
	if err := os.Remove(filepath.Join(dir, firewallStatePath)); err != nil {
		t.Fatal(err)
	}
	firewallCopyWrite = func(*safepath.Dir, string, []byte) error { return syscall.ENOSPC }
	t.Cleanup(func() { firewallCopyWrite = nil })
	if _, err := SettleStagedFirewall(dir, filepath.Join(dir, "csm.db")); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("staging approved missing copies: %v", err)
	}
}

func TestExportDoesNotHideDamagedOfflineCopy(t *testing.T) {
	for _, file := range []string{firewallStateCopy, firewallLeaseCopy} {
		dir := settledHost(t, "source")
		db := openStateLedger(t, dir)
		putTree(t, dir, map[string]string{"firewall/" + file: "{"})
		if _, err := db.Export(ExportOptions{StatePath: dir, DstPath: filepath.Join(t.TempDir(), "archive")}); err == nil {
			t.Errorf("silently replaced damaged %s", file)
		}
	}
}

func TestArchiveChecksMarkerWithoutRows(t *testing.T) {
	h := newSettleHost(t, "absent")
	h.write(t, "clock_reset.json", []byte("{"), nil)
	if _, err := SettleStagedFirewall(h.path, ""); err == nil {
		t.Fatal("damaged marker accepted without a ledger or rows")
	}
}

func TestExportRepinsLedgerAfterAFirewallChange(t *testing.T) {
	dir := settledHost(t, "source")
	fw, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	main := openStateLedger(t, dir)
	if err = main.SetMetaString("origin", "source"); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "archive")
	pins := 0
	_, err = main.Export(ExportOptions{StatePath: dir, DstPath: dst, CopyFirewall: func(out string, pin func() error) error {
		return fw.SnapshotWithLedger(out, func() error {
			pins++
			if pins == 2 {
				if setErr := main.SetMetaString("origin", "next"); setErr != nil {
					return setErr
				}
			}
			if pinErr := pin(); pinErr != nil {
				return pinErr
			}
			if pins == 1 {
				settleHost{path: dir}.save(t, fw, oneBlock("next"))
			}
			return nil
		})
	}})
	if err != nil || pins != 2 || main.bolt.Stats().OpenTxN != 0 {
		t.Fatalf("pins %d, open reads %d, error %v", pins, main.bolt.Stats().OpenTxN, err)
	}
	target := t.TempDir()
	if err = importHost(dst, target, "all"); err != nil {
		t.Fatal(err)
	}
	wantHost(t, target, "next", "source")
	if got, err := openStateLedger(t, target).ReadMetaString("origin"); err != nil || got != "next" {
		t.Fatalf("ledger %q, %v", got, err)
	}
}

func TestExportOmitsUnfilterableCopies(t *testing.T) {
	dir := settledHost(t, "source")
	fw, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	if err := os.Remove(filepath.Join(dir, firewallStatePath)); err != nil {
		t.Fatal(err)
	}
	archive := exportHost(t, dir, func(o *ExportOptions) {
		o.CopyFirewall = fw.SnapshotWithLedger
		o.IncludeFile = func(name string, _ os.FileInfo) bool { return filepath.Base(name) != firewallStateCopy }
	})
	if archiveEntryNames(t, archive)[firewallStateEntry] {
		t.Fatal("included a copy without checking the source filter")
	}
}

func TestStagedFirewallRecognizesFreshCopyDamage(t *testing.T) {
	h := newSettleHost(t, "absent")
	d, _, err := OpenFirewall(h.path, noMark)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	h.write(t, firewallStateCopy, []byte("{"), nil)
	if _, err := SettleStagedFirewall(h.path, ""); !errors.Is(err, ErrCorruptArchive) {
		t.Fatalf("fresh database with damaged rows: %v", err)
	}
}

func TestLiveExportDoesNotFillAnAbsentClockFromALaterSave(t *testing.T) {
	dir := closeLedger(t, restoreLedger(t, ledgerT0, false, "before"))
	fw, _, err := OpenFirewall(dir, noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Close() }()
	archive := exportHost(t, dir, func(o *ExportOptions) {
		o.CopyFirewall = func(out string, pin func() error) error {
			if err := fw.SnapshotWithLedger(out, pin); err != nil {
				return err
			}
			return fw.SaveLeaseCheckpoint(testClock(6))
		}
	})
	if archiveEntryNames(t, archive)["state/firewall/lease.json"] {
		t.Fatal("snapshot acquired the next change's clock")
	}
}

func TestOfflineExportSettlesTheSnapshotOnly(t *testing.T) {
	dir := settledHost(t, "before")
	putTree(t, dir, map[string]string{firewallStatePath: string(savedRowsNamed("after"))})
	before := treeText(t, filepath.Join(dir, "firewall"))
	archive := exportHost(t, dir)
	dst := t.TempDir()
	for _, name := range FirewallFiles {
		if err := os.WriteFile(filepath.Join(dst, name), archiveEntryBytes(t, archive, "state/firewall/"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := openTestJournal(t, dst)
	rows, revision, err := d.ReadFirewallState()
	if err != nil || len(rows.Blocked) != 1 || rows.Blocked[0].Reason != "after" {
		t.Fatalf("snapshot database = %+v, %v", rows, err)
	}
	if copy, stamp := readStateCopy(t, dst); len(copy.Blocked) != 1 || copy.Blocked[0].Reason != "after" || stamp == nil || stamp.Store != d.StoreID() || stamp.Revision != revision {
		t.Fatalf("snapshot copy = %+v, %+v", copy, stamp)
	}
	if got := treeText(t, filepath.Join(dir, "firewall")); !maps.Equal(got, before) {
		t.Fatal("offline export changed live files")
	}
}

func TestArchivePreservesOperatorFilesAndDamage(t *testing.T) {
	dir := settledHost(t, "source")
	keep := []string{".operator.7.tmp", "firewall/.state.json.unreadable-20260101T000000Z.7.tmp", "notes/.state.json.123.tmp", "firewall/firewall.db.unreadable-20260101T000000Z"}
	for _, name := range keep {
		putTree(t, dir, map[string]string{name: "operator"})
	}
	target := settledHost(t, "target")
	if err := importHost(exportHost(t, dir), target, "all"); err != nil {
		t.Fatal(err)
	}
	for _, name := range keep {
		if got, err := os.ReadFile(filepath.Join(target, name)); err != nil || string(got) != "operator" {
			t.Errorf("dropped %s: %q, %v", name, got, err)
		}
	}
}

func TestArchiveProtectsTheClockAndLedgerThroughAliases(t *testing.T) {
	state := settledHost(t, "source")
	for _, rel := range []string{"firewall/lease.json", "firewall/clock_reset.json", "csm.db", replaceListName, stateLockFileName} {
		if _, err := ArchiveJournalSource(state, filepath.Join(state, rel)); err == nil {
			t.Errorf("accepted archive output over %s", rel)
		}
	}
	rules := t.TempDir()
	putTree(t, rules, map[string]string{firewallLeaseCopy: "from rules", "clock_reset.json": "from rules"})
	archive := exportHost(t, closeLedger(t, restoreLedger(t, ledgerT0, false, "")), func(o *ExportOptions) { o.RulesPath = rules })
	alias := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(state, "firewall"), alias); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ImportOptions{SrcPath: archive, StatePath: state, RulesPath: alias}); err != nil {
		t.Fatal(err)
	}
	if ck, stamp := readLeaseCopy(t, alias); stamp == nil || ck.BootID != "source" {
		t.Fatalf("overwrote the clock with a rules entry: %+v, %+v", ck, stamp)
	}
	if _, err := os.Stat(filepath.Join(alias, "clock_reset.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("installed a reset through a rules alias: %v", err)
	}
}

func TestImportRefusesAmbiguousClockAndLedger(t *testing.T) {
	archive := exportHost(t, settledHost(t, "source"))
	for _, name := range []string{bboltSnapshotEntry, "state/firewall/lease.json", "state/firewall/lease.json/nested", "state/replace_list.json/item", "state/csm.lock/item"} {
		bad := filepath.Join(t.TempDir(), "duplicated")
		rewriteArchiveAppendingFile(t, archive, bad, name, []byte("{}"))
		target := settledHost(t, "target")
		before := treeText(t, target)
		err := importHost(bad, target, "all")
		if !errors.Is(err, ErrCorruptArchive) || !maps.Equal(before, treeText(t, target)) {
			t.Errorf("%s: import = %v, target unchanged = %v", name, err, maps.Equal(before, treeText(t, target)))
		}
	}
}

func TestImportStagesStateFilesWithBothDatabases(t *testing.T) {
	source, target := settledHost(t, "new"), settledHost(t, "old")
	for dir, value := range map[string]string{source: "new", target: "old"} {
		putTree(t, dir, map[string]string{"baseline.json": value, "firewall/notes": value, "nested/state": value})
	}
	archive := exportHost(t, source)
	before := treeText(t, target)
	normal := writeReplaceList
	writeReplaceList = func(string, os.FileMode, []byte) error { return syscall.ENOSPC }
	t.Cleanup(func() { writeReplaceList = normal })
	if err := importHost(archive, target, "all"); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("import failed to report the full disk: %v", err)
	}
	if !maps.Equal(treeText(t, target), before) {
		t.Error("some state files changed before the recovery list was durable")
	}
	writeReplaceList = normal
	if err := importHost(archive, target, "all"); err != nil {
		t.Fatal(err)
	}
	wantHost(t, target, "new", "new")
	for _, name := range []string{"baseline.json", "firewall/notes", "nested/state"} {
		if data, err := os.ReadFile(filepath.Join(target, name)); err != nil || string(data) != "new" {
			t.Errorf("%s = %q, %v", name, data, err)
		}
	}
}

func TestImportDoesNotFollowLinkedChildren(t *testing.T) {
	source := settledHost(t, "new")
	putTree(t, source, map[string]string{"aliases/setting": "new"})
	archive := exportHost(t, source)
	for _, mode := range []string{"baseline", "all"} {
		target, other := settledHost(t, "old"), t.TempDir()
		putTree(t, other, map[string]string{"setting": "old"})
		if err := os.Symlink(other, filepath.Join(target, "aliases")); err != nil {
			t.Fatal(err)
		}
		if err := importHost(archive, target, mode); err == nil {
			t.Errorf("%s import followed a link under state", mode)
		}
		if got, err := os.ReadFile(filepath.Join(other, "setting")); err != nil || string(got) != "old" {
			t.Errorf("%s changed the other directory: %q, %v", mode, got, err)
		}
		wantHost(t, target, "old", "old")
	}
}

func TestImportChecksTheEndOfTheArchive(t *testing.T) {
	archive := exportHost(t, settledHost(t, "new"))
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"bad", ""} {
		bad := filepath.Join(t.TempDir(), "bad")
		end := len(data)
		if suffix == "" {
			end--
		}
		if err := os.WriteFile(bad, append(data[:end:end], suffix...), 0600); err != nil {
			t.Fatal(err)
		}
		target := settledHost(t, "old")
		if err := importHost(bad, target, "all"); !errors.Is(err, ErrCorruptArchive) {
			t.Errorf("accepted an invalid archive end: %v", err)
		}
		wantHost(t, target, "old", "old")
	}
}

func TestArchiveKeepsOperatorFilesOutsideTheStateRoot(t *testing.T) {
	source := settledHost(t, "source")
	rules := t.TempDir()
	files := map[string]string{".state.json.777.tmp": "setting", "firewall/.lease.json.11.tmp": "sample"}
	putTree(t, rules, files)
	archive := exportHost(t, source, func(o *ExportOptions) { o.RulesPath = rules })
	target := t.TempDir()
	if _, err := Import(ImportOptions{SrcPath: archive, StatePath: t.TempDir(), RulesPath: target}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(treeText(t, target), files) {
		t.Errorf("missing rule files: %v", treeText(t, target))
	}
}

func TestExportRefusesOutputsLinkedToState(t *testing.T) {
	for _, suffix := range []string{"", ".sha256"} {
		dir := settledHost(t, "source")
		db := openStateLedger(t, dir)
		path := filepath.Join(dir, firewallStatePath)
		orig, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		archive := filepath.Join(t.TempDir(), "copy")
		if err := os.Link(path, archive+suffix); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Export(ExportOptions{StatePath: dir, DstPath: archive}); err == nil {
			t.Errorf("wrote through a link to state: %q", suffix)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != string(orig) {
			t.Errorf("changed the original state file: %v", err)
		}
	}
}

func TestExportRefusesUnreadableReset(t *testing.T) {
	dir := settledHost(t, "before")
	db := openStateLedger(t, dir)
	marker := filepath.Join(dir, clockResetPath)
	if err := os.Symlink("missing", marker); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Export(ExportOptions{StatePath: dir, DstPath: filepath.Join(t.TempDir(), "backup")}); err == nil {
		t.Error("discarded an unreadable clock reset")
	}
}

func TestImportCannotCreateDirectoriesOverReservedFiles(t *testing.T) {
	for _, name := range []string{"csm.lock", replaceListName, "firewall/clock_reset.json", "firewall/lease.json"} {
		source := settledHost(t, "new")
		target := t.TempDir()
		rules := t.TempDir()
		putTree(t, rules, map[string]string{name + "/child": "rules"})
		archive := exportHost(t, source, func(o *ExportOptions) { o.RulesPath = rules })
		if _, err := Import(ImportOptions{SrcPath: archive, StatePath: target, RulesPath: target}); err == nil {
			t.Errorf("accepted a rule below %s", name)
		}
		if _, err := os.Lstat(filepath.Join(target, name)); !os.IsNotExist(err) {
			t.Errorf("reserved path %s used as a rule directory: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(target, "csm.db")); !os.IsNotExist(err) {
			t.Errorf("published the ledger after an invalid rule path: %v", err)
		}
	}
}

func TestImportDoesNotResurrectAnObsoleteStampedClock(t *testing.T) {
	source := closeLedger(t, restoreLedger(t, ledgerT0, false, "source"))
	target := closeLedger(t, restoreLedger(t, ledgerT0, false, "target"))
	db, _, err := OpenFirewall(target, noMark)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := firewall.EncodeLeaseCopy(testClock(1), "older", 1)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target, "firewall", firewallLeaseCopy)
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := importHost(exportHost(t, source), target, "all"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("an older version would resume a clock that the target never saved: %v", err)
	}
}

func TestImportRejectsAFileAndItsChildBeforePublishing(t *testing.T) {
	source, rules := settledHost(t, "new"), t.TempDir()
	putTree(t, source, map[string]string{"notes": "new"})
	putTree(t, rules, map[string]string{"notes/child": "rule"})
	archive := exportHost(t, source, func(o *ExportOptions) { o.RulesPath = rules })
	target := settledHost(t, "old")
	_, err := Import(ImportOptions{StatePath: target, RulesPath: target, SrcPath: archive})
	if err == nil || ReplaceListSaved(target) {
		t.Errorf("conflicting targets in published recovery list: %v", err)
	}
	wantHost(t, target, "old", "old")
}

func TestArchiveExcludesTheCompleteConfirmationWindow(t *testing.T) {
	source := settledHost(t, "source")
	files := []string{"confirm_pending", "rollback.nft", "rollback.nft.config.json", "rollback.nft.state.json", "rollback.nft.restored"}
	for _, name := range files {
		putTree(t, source, map[string]string{
			"firewall/" + name:             "window",
			"firewall/." + name + ".7.tmp": "unfinished",
			"notes/." + name + ".7.tmp":    "operator",
		})
	}
	archive := exportHost(t, source)
	names := archiveEntryNames(t, archive)
	target := settledHost(t, "target")
	putTree(t, target, map[string]string{"firewall/rollback.nft.restored": "previous window"})
	if err := importHost(archive, target, "all"); err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if names["state/firewall/"+name] || names["state/firewall/."+name+".7.tmp"] {
			t.Errorf("archived a confirmation window file for %s", name)
		}
		if _, err := os.Stat(filepath.Join(target, "firewall", name)); !os.IsNotExist(err) {
			t.Errorf("restored or retained %s: %v", name, err)
		}
		if !names["state/notes/."+name+".7.tmp"] {
			t.Errorf("excluded an operator file named after %s", name)
		}
	}
}

func TestExportDoesNotAddRowsSavedAfterAnEmptySnapshot(t *testing.T) {
	for _, journal := range []bool{false, true} {
		dir := closeLedger(t, restoreLedger(t, ledgerT0, false, ""))
		if journal {
			root := filepath.Join(dir, "firewall")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := openTestJournal(t, root).Close(); err != nil {
				t.Fatal(err)
			}
		}
		archive := exportHost(t, dir, func(o *ExportOptions) {
			o.CopyFirewall = func(out string, pin func() error) error {
				// The daemon has not attached its firewall database yet.
				if err := pin(); err != nil {
					return err
				}
				if err := CopyFirewallFiles(dir, out); err != nil {
					return err
				}
				// Startup can retry as soon as the copy lock is released.
				fw, _, err := OpenFirewall(dir, noMark)
				if err != nil {
					return err
				}
				defer func() { _ = fw.Close() }()
				settleHost{path: dir}.save(t, fw, oneBlock("later"))
				return fw.SaveLeaseCheckpoint(testClock(9))
			}
		})
		names := archiveEntryNames(t, archive)
		if names[journalEntry] != journal || names[firewallStateEntry] || names["state/firewall/lease.json"] {
			t.Errorf("journal %t: the archive picked up a later save: %v", journal, names)
		}
	}
}

// The destination can be on a share that maps root to another account, and
// can already exist. An archive is a new file either way: whoever made or
// still has the old one open gets nothing of it.
func TestExportReplacesAnExistingOutput(t *testing.T) {
	db := openStateLedger(t, settledHost(t, "source"))
	archive := filepath.Join(t.TempDir(), "copy")
	for _, path := range []string{archive, archive + ".sha256"} {
		if err := os.WriteFile(path, []byte("old"), 0o666); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}
		held, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if data, err := io.ReadAll(held); err != nil || string(data) != "old" {
				t.Errorf("a holder of the old %s reads %d bytes, %v", filepath.Base(path), len(data), err)
			}
			_ = held.Close()
		}()
	}
	if _, err := db.Export(ExportOptions{StatePath: filepath.Dir(db.path), DstPath: archive}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{archive, archive + ".sha256"} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || info.Size() < 10 {
			t.Errorf("%s: %+v, %v", path, info, err)
		}
	}
}
