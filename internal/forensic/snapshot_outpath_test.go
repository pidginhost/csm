package forensic

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func minimalSnapshot(out string) Snapshot {
	return Snapshot{
		Account:   "alice",
		OutPath:   out,
		Timestamp: time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC),
		Sources: Sources{
			DiscoverTargets: func(string) []SchemaTarget { return nil },
			ListRecentFiles: func(_ string, _ time.Time) ([]byte, error) { return []byte("none\n"), nil },
		},
	}
}

// The archive and its sidecar were written with os.WriteFile, which follows
// a symlink already sitting at the destination. A compromised account with
// its own code execution pre-creates /tmp/acct.tar.gz -> another tenant's
// file (outside its own home, so the out-path guard passes) and root
// overwrites that file with the tar stream. The archive is written as a new
// file only: an existing path, symlink or not, is refused untouched.
func TestSnapshot_Write_RefusesExistingOrSymlinkedOutPath(t *testing.T) {
	tmp := t.TempDir()
	victim := filepath.Join(tmp, "victim.php")
	if err := os.WriteFile(victim, []byte("<?php // other tenant"), 0o644); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(tmp, "snap.tar.gz")
	if err := os.Symlink(victim, planted); err != nil {
		t.Fatal(err)
	}
	if _, _, err := minimalSnapshot(planted).Write(); err == nil {
		t.Fatal("archive written through a planted symlink")
	}
	if got, _ := os.ReadFile(victim); string(got) != "<?php // other tenant" {
		t.Fatalf("symlink target overwritten: %q", got)
	}
	if _, err := os.Lstat(planted + ".sha256"); !os.IsNotExist(err) {
		t.Fatalf("sidecar created next to a refused archive: %v", err)
	}

	existing := filepath.Join(tmp, "existing.tar.gz")
	if err := os.WriteFile(existing, []byte("previous evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := minimalSnapshot(existing).Write(); err == nil {
		t.Fatal("existing archive overwritten")
	}
	if got, _ := os.ReadFile(existing); string(got) != "previous evidence" {
		t.Fatalf("existing archive clobbered: %q", got)
	}
}

// The archive is created before its checksum sidecar. If the sidecar path is
// already occupied, returning an error while leaving a complete-looking
// archive behind gives an operator evidence with no integrity record and
// prevents a clean retry at the same path.
func TestSnapshot_Write_RemovesArchiveWhenSidecarCreationFails(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.Join(tmp, "snap.tar.gz")
	sidecar := out + ".sha256"
	if err := os.WriteFile(sidecar, []byte("existing integrity record"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := minimalSnapshot(out).Write(); err == nil {
		t.Fatal("snapshot succeeded despite an occupied sidecar path")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("archive left behind after sidecar failure: %v", err)
	}
	if got, err := os.ReadFile(sidecar); err != nil || string(got) != "existing integrity record" {
		t.Fatalf("existing sidecar changed: data=%q err=%v", got, err)
	}
}

// cPanel can place an account on a further home partition such as /home2.
// Evidence written there is readable by the suspect account, so the guard
// must follow the account's real home, not assume /home/<account>.
func TestSnapshot_Write_RefusesOutPathInHomeOnPartition(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home2", "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(home, "snap.tar.gz")
	s := minimalSnapshot(out)
	s.Home = home
	if _, _, err := s.Write(); err == nil {
		t.Fatal("archive written inside the account's home on a further partition")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("archive left in the account's home: %v", err)
	}
}

// The recent-files listing walks the account's real home.
func TestSnapshot_Write_ListsRecentFilesUnderAccountHome(t *testing.T) {
	const home = "/home2/alice"
	var listed string
	s := minimalSnapshot(filepath.Join(t.TempDir(), "snap.tar.gz"))
	s.Home = home
	s.Sources.ListRecentFiles = func(root string, _ time.Time) ([]byte, error) {
		listed = root
		return []byte("none\n"), nil
	}
	if _, _, err := s.Write(); err != nil {
		t.Fatal(err)
	}
	if listed != home {
		t.Fatalf("recent files listed under %q, want %q", listed, home)
	}
}

func TestValidateOutPathStillProtectsPrimaryHomeAfterMove(t *testing.T) {
	if err := ValidateOutPath("alice", "/home2/alice", "/home/alice/snapshot.tar.gz"); err == nil {
		t.Fatal("accepted the account's old home as an evidence destination")
	}
}
