package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

func commitDuringExport(t *testing.T, j *FirewallJournal, state, id string) {
	t.Helper()
	if err := j.BeginFirewallAction(journalRecord(id, time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state+".new", []byte(id), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(state+".new", state); err != nil {
		t.Fatal(err)
	}
	finishJournal(t, j, id, firewall.JournalApplied, time.Now())
}

// A change after the journal snapshot and before the ordinary state walk
// must not make its way into the archive without its history.
func TestExportPinsRowsWithLiveJournal(t *testing.T) {
	for _, action := range []string{"create", "replace"} {
		t.Run(action, func(t *testing.T) {
			dir := journalHost(t, "source")
			j := openTestJournal(t, filepath.Join(dir, "firewall"))
			state := filepath.Join(dir, firewallStatePath)
			if action == "create" {
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
			}
			archive := exportHost(t, dir, func(o *ExportOptions) {
				o.CopyJournal = func(path string, pin func() error) (bool, error) {
					if err := j.SnapshotWithState(path, pin); err != nil {
						return false, err
					}
					commitDuringExport(t, j, state, "later")
					return true, nil
				}
			})
			if data, err := os.ReadFile(state); err != nil || string(data) != "later" {
				t.Fatalf("live state %q, %v", data, err)
			}
			dst := journalHost(t, "target")
			if err := importHost(archive, dst, "all"); err != nil {
				t.Fatal(err)
			}
			if action == "create" {
				wantTargetJournal(t, dst)
			} else {
				wantSourceJournal(t, dst)
			}
		})
	}
}

// A commit between opening the rows and acquiring the journal read
// transaction requires a fresh pair. No archive bytes may precede it.
func TestExportRepinsRowsAfterConcurrentCommit(t *testing.T) {
	dir := journalHost(t, "source")
	j := openTestJournal(t, filepath.Join(dir, "firewall"))
	state := filepath.Join(dir, firewallStatePath)
	pins := 0
	archive := exportHost(t, dir, func(o *ExportOptions) {
		o.CopyJournal = func(path string, pin func() error) (bool, error) {
			return true, j.SnapshotWithState(path, func() error {
				pins++
				if err := pin(); err != nil || pins > 1 {
					return err
				}
				commitDuringExport(t, j, state, "between")
				return nil
			})
		}
	})
	dst := t.TempDir()
	if err := importHost(archive, dst, "all"); err != nil {
		t.Fatal(err)
	}
	restored := openTestJournal(t, filepath.Join(dst, "firewall"))
	rec, err := restored.FirewallActionRecord("between")
	if _, got := readStateFiles(t, dst); err != nil || pins != 2 || string(got) != "between" || rec.Phase != firewall.JournalApplied || rec.AuditPending {
		t.Fatalf("pins %d, rows %q, journal %s, pending %t, %v", pins, got, rec.Phase, rec.AuditPending, err)
	}
}

func TestExportCannotReplaceFirewallState(t *testing.T) {
	dir := journalHost(t, "target")
	db := openFirewallStore(t, dir)
	alias := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(filepath.Join(dir, "firewall"), alias); err != nil {
		t.Fatal(err)
	}
	_, err := db.Export(ExportOptions{StatePath: dir, DstPath: filepath.Join(alias, "state.json")})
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
		for _, only := range []string{"all", "baseline"} {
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

// A late I/O error can make a staged journal unavailable even after a
// successful validation. Preserve the old pair, including absent files.
func TestRestoreFirewallFilesRollsBackOnJournalError(t *testing.T) {
	for _, prior := range []string{"both", "no rows", "no journal"} {
		t.Run(prior, func(t *testing.T) {
			target := journalHost(t, "target")
			state := filepath.Join(target, firewallStatePath)
			history := filepath.Join(target, FirewallJournalPath)
			if prior == "no rows" {
				if err := os.Remove(state); err != nil {
					t.Fatal(err)
				}
			}
			if prior == "no journal" {
				if err := os.Remove(history); err != nil {
					t.Fatal(err)
				}
			}
			stage := t.TempDir()
			if err := os.MkdirAll(filepath.Dir(filepath.Join(stage, firewallStateEntry)), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stage, firewallStateEntry), []byte("source"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := restoreFirewallFiles(stage, target, true); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected the missing journal error, got %v", err)
			}
			if data, err := os.ReadFile(state); prior == "no rows" {
				if !os.IsNotExist(err) {
					t.Fatalf("unexpected state %q, %v", data, err)
				}
			} else if err != nil || string(data) != "target" {
				t.Errorf("saved rows after failed import: %q, %v", data, err)
			}
			if prior == "no journal" {
				if _, err := os.Stat(history); !os.IsNotExist(err) {
					t.Fatalf("unexpected journal: %v", err)
				}
			} else if got := journalPhases(t, target, true); len(got) != 3 || got["target-open"] != firewall.JournalPlanned {
				t.Fatalf("history after failed import: %v", got)
			}
		})
	}
}
