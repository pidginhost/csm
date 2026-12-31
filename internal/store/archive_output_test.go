package store

import (
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/safepath"
)

func TestExportRollsBackChecksumOnArchiveRenameFailure(t *testing.T) {
	for _, prior := range []string{"", "old checksum"} {
		t.Run("prior="+prior, func(t *testing.T) {
			dst := t.TempDir()
			putTree(t, dst, map[string]string{"copy": "last good archive"})
			if prior != "" {
				putTree(t, dst, map[string]string{"copy.sha256": prior})
			}
			before := treeOf(t, dst)
			dir, openErr := safepath.OpenDir(dst)
			if openErr != nil {
				t.Fatal(openErr)
			}
			defer func() { _ = dir.Close() }()
			stage := func(name string) *archiveOutput {
				t.Helper()
				out, err := planArchiveOutput(dir, name)
				if err != nil {
					t.Fatal(err)
				}
				if err := out.create(); err != nil {
					t.Fatal(err)
				}
				if _, err := out.file.WriteString("new " + name); err != nil {
					t.Fatal(err)
				}
				if err := out.finish(); err != nil {
					t.Fatal(err)
				}
				if err := out.check(); err != nil {
					t.Fatal(err)
				}
				return out
			}
			archive, checksum := stage("copy"), stage("copy.sha256")
			// Lose the staged archive after both files passed their checks.
			if err := dir.Remove(archive.staged.Name()); err != nil {
				t.Fatal(err)
			}
			err := commitArchiveOutputs(archive, checksum)
			archive.discard()
			checksum.discard()
			if !errors.Is(err, os.ErrNotExist) || !sameTree(before, treeOf(t, dst)) {
				t.Fatalf("failed publication left %v, error %v", treeText(t, dst), err)
			}
		})
	}
}

func TestExportKeepsExistingFilesOnFailure(t *testing.T) {
	for _, failure := range []string{"state alias", "parent of link target", "rules", "linked checksum", "failed walk"} {
		t.Run(failure, func(t *testing.T) {
			state, dst := t.TempDir(), t.TempDir()
			db := openStateLedger(t, state)
			opts := ExportOptions{StatePath: state, DstPath: filepath.Join(dst, "copy")}
			putTree(t, dst, map[string]string{"copy": "last good archive", "copy.sha256": "last good checksum"})
			switch failure {
			case "state alias", "parent of link target":
				putTree(t, state, map[string]string{"state.json": "saved state"})
				alias := filepath.Join(dst, "alias")
				target := state
				opts.DstPath = filepath.Join(alias, "state.json")
				if failure == "parent of link target" {
					target = filepath.Join(state, "nested")
					if err := os.Mkdir(target, 0o700); err != nil {
						t.Fatal(err)
					}
					opts.DstPath = alias + "/../state.json"
				}
				if err := os.Symlink(target, alias); err != nil {
					t.Fatal(err)
				}
			case "rules":
				opts.RulesPath = dst
			case "linked checksum":
				if err := os.Link(opts.DstPath+".sha256", filepath.Join(state, "other")); err != nil {
					t.Fatal(err)
				}
			case "failed walk":
				opts.RulesPath = filepath.Join(state, "regular")
				putTree(t, state, map[string]string{"regular": "not a directory"})
			}
			before, saved := treeOf(t, dst), treeOf(t, state)
			if _, err := db.Export(opts); err == nil {
				t.Error("export succeeded")
			}
			if !sameTree(before, treeOf(t, dst)) || !sameTree(saved, treeOf(t, state)) {
				t.Error("refused export changed the source or the previous archive")
			}
		})
	}
}

func TestExportDetectsDestinationChangeDuringWalk(t *testing.T) {
	for _, change := range []string{"archive", "checksum", "staged file", "directory"} {
		t.Run(change, func(t *testing.T) {
			state, dst := t.TempDir(), t.TempDir()
			db := openStateLedger(t, state)
			putTree(t, state, map[string]string{"note": "included", "copy": "saved state", "copy.sha256": "saved checksum"})
			before := treeOf(t, state)
			archive := filepath.Join(dst, "copy")
			moved := filepath.Join(t.TempDir(), "moved")
			leaf := "copy"
			if change == "checksum" {
				leaf += ".sha256"
			}
			changed := false
			_, err := db.Export(ExportOptions{
				StatePath: state, DstPath: archive,
				IncludeFile: func(path string, _ os.FileInfo) bool {
					if path != filepath.Join(state, "note") {
						return true
					}
					changed = true
					if change == "directory" {
						if err := os.Rename(dst, moved); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(state, dst); err != nil {
							t.Fatal(err)
						}
						return true
					}
					if change == "staged file" {
						files, err := os.ReadDir(dst)
						if err != nil || len(files) != 1 || !IsExportScratch(files[0].Name()) {
							t.Fatalf("expected one staged file, got %v, %v", files, err)
						}
						leaf = files[0].Name()
					}
					putTree(t, dst, map[string]string{"new": "another writer"})
					if err := os.Rename(filepath.Join(dst, "new"), filepath.Join(dst, leaf)); err != nil {
						t.Fatal(err)
					}
					return true
				},
			})
			if !changed || err == nil {
				t.Errorf("changed = %t, export error = %v", changed, err)
			}
			if !sameTree(before, treeOf(t, state)) {
				t.Error("export changed the source")
			}
			if change == "directory" {
				if files, err := os.ReadDir(moved); err != nil || len(files) != 0 {
					t.Errorf("left files in the original destination: %v, %v", files, err)
				}
			} else if files := treeText(t, dst); len(files) != 1 || files[leaf] != "another writer" {
				t.Error("export removed or replaced another writer's output")
			}
		})
	}
}

// Only the finished export belongs on a share that maps root to another
// account. A raw database must stay private and its owner checks still apply.
func TestExportKeepsDatabaseSnapshotsOffTheShare(t *testing.T) {
	state, dst := settledHost(t, "source"), t.TempDir()
	db := openStateLedger(t, state)
	checked := false
	archive := filepath.Join(dst, "archive")
	_, err := db.Export(ExportOptions{
		StatePath: state, DstPath: archive,
		CopyFirewall: func(out string, pin func() error) error {
			checked = true
			if files, err := os.ReadDir(dst); err != nil || len(files) != 0 {
				t.Errorf("database staging on the share: %v, %v", files, err)
			}
			return CopyFirewallFiles(state, out)
		},
	})
	if err != nil || !checked {
		t.Fatalf("checked = %t, export error = %v", checked, err)
	}
	names := archiveEntryNames(t, archive)
	if !names[bboltSnapshotEntry] || !names[journalEntry] {
		t.Fatal("export omitted a database")
	}
}

func testExportStage(t *testing.T, state string) (dir, ledger string) {
	t.Helper()
	dir = filepath.Join(state, ".csm-export-"+rand.Text())
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	return dir, exportLedgerName(parent, info)
}

func TestOpenPreservesExportLookalikes(t *testing.T) {
	state := t.TempDir()
	if err := openStateLedger(t, state).Close(); err != nil {
		t.Fatal(err)
	}
	putTree(t, state, map[string]string{
		"csm-export-bbolt-1.snap":                                  "operator notes",
		"csm-export-bbolt-2.snap.journal":                          "a regular file",
		"csm-export-bbolt-3.snap.journal/firewall/state.json":      "operator state",
		"csm-export-bbolt-4.snap.journal/firewall/.session-free-1": "unrelated",
		"csm-export-bbolt-123.snap":                                "saved copy",
		"csm-export-bbolt-123.snap.journal/firewall/firewall.db":   "saved copy",
		"csm-export-bbolt-9.snap.journal/notes":                    "not ours",
		"csm-export-bbolt-9.snap.bak":                              "not ours",
		".session-free-123":                                        "operator notes",
	})
	if err := os.Mkdir(filepath.Join(state, "csm-export-bbolt-5.snap.journal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(state, "csm-export-bbolt-1.snap"), filepath.Join(state, "csm-export-bbolt-6.snap")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("csm-export-bbolt-3.snap.journal", filepath.Join(state, "csm-export-bbolt-7.snap.journal")); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"notes", "firewall/notes", "firewall/.firewall.db.1.tmp", "firewall/.session-free-1"} {
		dir, ledger := testExportStage(t, state)
		putTree(t, dir, map[string]string{
			ledger: "partial copy", FirewallJournalPath: "copy", extra: "operator notes",
		})
	}
	linked, ledger := testExportStage(t, state)
	if err := os.Link(filepath.Join(state, "csm-export-bbolt-1.snap"), filepath.Join(linked, ledger)); err != nil {
		t.Fatal(err)
	}
	shared, ledger := testExportStage(t, state)
	putTree(t, shared, map[string]string{ledger: "copy", FirewallJournalPath: "operator notes"})
	if err := os.Chmod(filepath.Join(shared, FirewallJournalPath), 0o640); err != nil {
		t.Fatal(err)
	}
	// Moving a saved export from another store preserves its inode.
	moved, ledger := testExportStage(t, t.TempDir())
	putTree(t, moved, map[string]string{ledger: "saved copy"})
	if err := os.Rename(moved, filepath.Join(state, filepath.Base(moved))); err != nil {
		t.Fatal(err)
	}
	before := treeOf(t, state)
	openStateLedger(t, state)
	after := treeOf(t, state)
	for name, want := range before {
		if name != "csm.db" && after[name] != want {
			t.Errorf("opening the store changed %s", name)
		}
	}
}

// A directory at the original path need not be the export we started.
func TestExportPreservesReplacedSnapshotDirectory(t *testing.T) {
	state := t.TempDir()
	db := openStateLedger(t, state)
	var replacement string
	_, err := db.Export(ExportOptions{
		StatePath: state, DstPath: filepath.Join(t.TempDir(), "archive"),
		CopyFirewall: func(out string, _ func() error) error {
			replacement = filepath.Dir(out)
			if err := os.Rename(replacement, filepath.Join(state, "moved")); err != nil {
				t.Fatal(err)
			}
			putTree(t, replacement, map[string]string{"notes": "operator notes"})
			return errStopped
		},
	})
	if !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(replacement, "notes")); err != nil || string(data) != "operator notes" {
		t.Fatalf("replacement changed: %v", err)
	}
}

// Export may walk a separate source of state files. Opening that store
// must not collect the exporter's active copies.
func TestExportStagesBesideTheLockedDatabase(t *testing.T) {
	state, source := t.TempDir(), t.TempDir()
	alias := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(state, alias); err != nil {
		t.Fatal(err)
	}
	db := openStateLedger(t, alias)
	// The configured directory link may now lead to the other store.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, alias); err != nil {
		t.Fatal(err)
	}
	checked := false
	_, err := db.Export(ExportOptions{
		StatePath: source, DstPath: filepath.Join(t.TempDir(), "archive"),
		CopyFirewall: func(out string, _ func() error) error {
			checked = true
			openStateLedger(t, source)
			original, err := os.Stat(state)
			if err != nil {
				t.Fatal(err)
			}
			current, err := os.Stat(filepath.Dir(filepath.Dir(out)))
			if err != nil || !os.SameFile(original, current) {
				t.Error("staged the export outside the locked store")
			}
			return nil
		},
	})
	if !checked || err != nil {
		t.Fatalf("checked = %t, export error = %v", checked, err)
	}
}

func TestOpenContinuesAfterExportCleanupError(t *testing.T) {
	state := t.TempDir()
	bad, ledger := testExportStage(t, state)
	link := filepath.Join(bad, ledger)
	if err := os.Symlink("../csm.db", link); err != nil {
		t.Fatal(err)
	}
	good, ledger := testExportStage(t, state)
	putTree(t, good, map[string]string{ledger: "partial copy"})
	log := captureStderr(t, func() { openStateLedger(t, state) })
	if !strings.Contains(log, "removing interrupted export snapshots") {
		t.Errorf("missing cleanup warning: %s", log)
	}
	if target, err := os.Readlink(link); err != nil || target != "../csm.db" {
		t.Errorf("changed the operator link: %q, %v", target, err)
	}
	if _, err := os.Stat(good); !os.IsNotExist(err) {
		t.Errorf("left another interrupted export behind: %v", err)
	}
}

// Exit after both database copies are complete, without running Export's defers.
func TestOpenRemovesInterruptedExportSnapshots(t *testing.T) {
	const crash = 42
	if state := os.Getenv("CSM_TEST_EXPORT_STATE"); state != "" {
		_, err := openStateLedger(t, state).Export(ExportOptions{
			StatePath: state, DstPath: "archive",
			IncludeFile: func(path string, _ os.FileInfo) bool {
				if path == filepath.Join(state, firewallStatePath) {
					os.Exit(crash)
				}
				return true
			},
		})
		t.Fatalf("did not reach the firewall copy filter: %v", err)
	}

	state := settledHost(t, "source")
	before := dirNames(t, state)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "CSM_TEST_EXPORT_STATE="+state)
	if out, err := cmd.CombinedOutput(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != crash {
		t.Fatalf("interrupted export: %v\n%s", err, out)
	}
	var ledger, journal string
	if err := filepath.WalkDir(state, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		switch {
		case strings.HasSuffix(path, ".snap"):
			ledger = path
		case entry.Name() == FirewallJournalName && path != filepath.Join(state, FirewallJournalPath):
			journal = path
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{ledger, journal} {
		if err := verifySnapshot(path); err != nil {
			t.Fatalf("expected a complete snapshot at %q: %v", path, err)
		}
	}
	// A stop during sanitization also leaves the compaction output beside the ledger.
	putTree(t, filepath.Dir(ledger), map[string]string{".session-free-123": "partial copy"})

	// A copy saved by the operator has all the same names and modes.
	saved := t.TempDir()
	savedStage := filepath.Join(saved, filepath.Base(filepath.Dir(ledger)))
	putTree(t, savedStage, treeText(t, filepath.Dir(ledger)))
	savedCopy := treeOf(t, savedStage)
	openStateLedger(t, saved)
	if _, err := os.Stat(savedStage); err != nil || !sameTree(savedCopy, treeOf(t, savedStage)) {
		t.Errorf("opening another store changed the saved copy: %v", err)
	}

	// Open joins the configured path with csm.db before locking. The raw
	// path here resolves to a different store through the directory link.
	alias := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(state, "firewall"), alias); err != nil {
		t.Fatal(err)
	}
	interrupted := treeOf(t, state)
	openStateLedger(t, alias+"/..")
	if !sameTree(interrupted, treeOf(t, state)) {
		t.Error("opening another store removed snapshots outside its lock")
	}
	openStateLedger(t, state)
	if after := dirNames(t, state); !slices.Equal(after, before) {
		t.Fatalf("after recovery: %v, want %v", after, before)
	}
}
