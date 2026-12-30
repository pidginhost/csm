package store

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

// firewallSnapshotHost opens a store with a committed firewall snapshot and
// a named row in a firewall bucket outside it.
func firewallSnapshotHost(t *testing.T, state firewall.FirewallState, name string) (string, *DB) {
	t.Helper()
	path := t.TempDir()
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ReplaceFirewallState(0, state); err != nil {
		t.Fatal(err)
	}
	updateFirewallStore(t, db, func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("fw:extra"))
		if err != nil {
			return err
		}
		return b.Put([]byte(name), []byte("kept"))
	})
	return path, db
}

func updateFirewallStore(t *testing.T, db *DB, change func(*bolt.Tx) error) {
	t.Helper()
	if err := db.bolt.Update(change); err != nil {
		t.Fatal(err)
	}
}

func damageFirewallSnapshot(t *testing.T, db *DB) {
	t.Helper()
	updateFirewallStore(t, db, func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(firewallSnapshotBucket)).Put([]byte(firewallSnapshotKey), []byte("{}"))
	})
}

func exportFirewallArchive(t *testing.T, db *DB, statePath string) string {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "snapshot.csmbak")
	if _, err := db.Export(ExportOptions{StatePath: statePath, RulesPath: t.TempDir(), DstPath: archive, Manifest: defaultManifest()}); err != nil {
		t.Fatal(err)
	}
	return archive
}

func importFirewallArchive(archive, statePath string) error {
	_, err := Import(ImportOptions{SrcPath: archive, StatePath: statePath, RulesPath: filepath.Dir(archive), Only: "firewall", CurrentPlatform: defaultPlatform()})
	return err
}

func targetFirewallState() firewall.FirewallState {
	state := completeFirewallState()
	state.Blocked = state.Blocked[1:]
	return state
}

func openFirewallStore(t *testing.T, path string) *DB {
	t.Helper()
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestArchiveImportFirewallReplacesTheSnapshot(t *testing.T) {
	sourcePath, source := firewallSnapshotHost(t, targetFirewallState(), "from-archive")
	if _, err := source.ReplaceFirewallState(1, completeFirewallState()); err != nil {
		t.Fatal(err)
	}
	archive := exportFirewallArchive(t, source, sourcePath)
	targetPath, target := firewallSnapshotHost(t, targetFirewallState(), "local")
	_ = target.Close()
	if err := importFirewallArchive(archive, targetPath); err != nil {
		t.Fatalf("import = %v", err)
	}
	db := openFirewallStore(t, targetPath)
	assertFirewallSnapshot(t, db, completeFirewallState(), 2)
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("fw:extra"))
		if string(b.Get([]byte("from-archive"))) != "kept" || string(b.Get([]byte("local"))) != "kept" {
			t.Error("firewall buckets outside the snapshot were not merged")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveImportFirewallRefusesUnreadableSource(t *testing.T) {
	put := func(bucket, key, value string) func(*testing.T, *DB) {
		return func(t *testing.T, db *DB) {
			updateFirewallStore(t, db, func(tx *bolt.Tx) error {
				return tx.Bucket([]byte(bucket)).Put([]byte(key), []byte(value))
			})
		}
	}
	for name, c := range map[string]struct {
		damage func(*testing.T, *DB)
		want   error
	}{
		"damaged metadata": {damageFirewallSnapshot, firewall.ErrStateCorrupt},
		"changed rows":     {put("fw:blocked", "192.0.2.99", "{}"), firewall.ErrStateCorrupt},
		"newer version":    {put(firewallSnapshotBucket, firewallSnapshotKey, `{"version":2}`), firewall.ErrStateUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			sourcePath, source := firewallSnapshotHost(t, completeFirewallState(), "from-archive")
			c.damage(t, source)
			archive := exportFirewallArchive(t, source, sourcePath)
			targetPath, target := firewallSnapshotHost(t, targetFirewallState(), "local")
			_ = target.Close()
			before := readFirewallImportImage(t, targetPath)
			if err := importFirewallArchive(archive, targetPath); !errors.Is(err, c.want) {
				t.Fatalf("import = %v, want %v", err, c.want)
			}
			assertFirewallImportUnchanged(t, targetPath, before)
			assertFirewallSnapshot(t, openFirewallStore(t, targetPath), targetFirewallState(), 1)
		})
	}
}

func TestArchiveImportFirewallKeepsALocalSnapshot(t *testing.T) {
	sourcePath := t.TempDir()
	source := openFirewallStore(t, sourcePath)
	updateFirewallStore(t, source, func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("fw:blocked")).Put([]byte("legacy-row"), []byte("legacy"))
	})
	archive := exportFirewallArchive(t, source, sourcePath)
	targetPath, target := firewallSnapshotHost(t, targetFirewallState(), "local")
	_ = target.Close()
	if err := importFirewallArchive(archive, targetPath); err != nil {
		t.Fatalf("import = %v", err)
	}
	assertFirewallSnapshot(t, openFirewallStore(t, targetPath), targetFirewallState(), 1)
}
