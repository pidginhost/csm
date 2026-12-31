package store

import (
	"errors"
	"os"
	"path/filepath"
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

// A crash during an export must not leave a full database copy behind for good.
func TestOpenRemovesInterruptedExportSnapshots(t *testing.T) {
	state := t.TempDir()
	if err := openStateLedger(t, state).Close(); err != nil {
		t.Fatal(err)
	}
	putTree(t, state, map[string]string{
		"csm-export-bbolt-123.snap":                              "database copy",
		"csm-export-bbolt-123.snap.journal/firewall/firewall.db": "firewall copy",
		"csm-export-bbolt-9.snap.journal/notes":                  "not ours",
		"csm-export-bbolt-9.snap.bak":                            "not ours",
	})
	for _, dir := range []string{"csm-export-bbolt-123.snap.journal", "csm-export-bbolt-123.snap.journal/firewall"} {
		if err := os.Chmod(filepath.Join(state, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	openStateLedger(t, state)
	for name, want := range map[string]bool{
		"csm-export-bbolt-123.snap": false, "csm-export-bbolt-123.snap.journal": false,
		"csm-export-bbolt-9.snap.journal/notes": true, "csm-export-bbolt-9.snap.bak": true,
	} {
		if _, err := os.Lstat(filepath.Join(state, name)); (err == nil) != want {
			t.Errorf("%s kept %t, want %t (%v)", name, err == nil, want, err)
		}
	}
}
