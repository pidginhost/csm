package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pidginhost/csm/internal/webmfa"
	bolt "go.etcd.io/bbolt"
)

var fixtureMFAKey = rand.Text()[:20]

func testEnrollment() webmfa.Enrollment {
	return webmfa.Enrollment{
		Secret:     []byte(fixtureMFAKey),
		EnrolledAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		LastStep:   59000123,
	}
}

func TestWebUIMFAPersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := testEnrollment()
	if err = db.PutWebUIMFA("operator", want); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	got, err := db.LoadWebUIMFA()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d enrollments, want 1", len(got))
	}
	e, ok := got["operator"]
	if !ok {
		t.Fatal("enrollment missing after reopen")
	}
	if !bytes.Equal(e.Secret, want.Secret) || !e.EnrolledAt.Equal(want.EnrolledAt) || e.LastStep != want.LastStep {
		t.Fatal("enrollment changed across reopen")
	}
	now := time.Unix(want.LastStep*webmfa.StepSeconds, 0)
	manager, err := webmfa.New(db, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if result := manager.Check("operator", "credential", webmfa.Code(e.Secret, want.LastStep)); result.Outcome != webmfa.Replay {
		t.Fatalf("reopened store returned %v for the last accepted step", result.Outcome)
	}
}

func TestWebUIMFALoadEmpty(t *testing.T) {
	db := openTestDB(t)
	got, err := db.LoadWebUIMFA()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("want an empty non-nil map, got %#v", got)
	}
}

func TestWebUIMFADelete(t *testing.T) {
	db := openTestDB(t)
	if err := db.PutWebUIMFA("operator", testEnrollment()); err != nil {
		t.Fatal(err)
	}
	if err := db.PutWebUIMFA("other", testEnrollment()); err != nil {
		t.Fatal(err)
	}
	deleted, err := db.DeleteWebUIMFA("operator")
	if err != nil || !deleted {
		t.Fatalf("first delete = %v, %v; want true, nil", deleted, err)
	}
	deleted, err = db.DeleteWebUIMFA("operator")
	if err != nil || deleted {
		t.Fatalf("second delete = %v, %v; want false, nil", deleted, err)
	}
	got, err := db.LoadWebUIMFA()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["operator"]; ok || len(got) != 1 {
		t.Fatalf("delete removed the wrong enrollments: %v", slices.Collect(maps.Keys(got)))
	}
}

func TestWebUIMFACorruptEntryKept(t *testing.T) {
	db := openTestDB(t)
	if err := db.PutWebUIMFA("good", testEnrollment()); err != nil {
		t.Fatal(err)
	}
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(webUIMFABucket)).Put([]byte("broken"), []byte(`{"last_step":7,"secret":"not base64!"}`))
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.LoadWebUIMFA()
	if err != nil {
		t.Fatalf("an undecodable entry failed the whole load: %v", err)
	}
	broken, ok := got["broken"]
	if !ok {
		t.Fatal("undecodable entry dropped; its name would lose the second factor")
	}
	if len(broken.Secret) != 0 || !broken.EnrolledAt.IsZero() || broken.LastStep != 0 {
		t.Fatalf("undecodable entry not zeroed: %+v", broken)
	}
	if good := got["good"]; !bytes.Equal(good.Secret, testEnrollment().Secret) {
		t.Fatal("a corrupt entry disturbed a good one")
	}
}

// assertSnapshotHasNoMFA fails when snapshot bytes carry the MFA bucket or the
// encoded secret, live or in free pages.
func assertSnapshotHasNoMFA(t *testing.T, snapshotBytes []byte) {
	t.Helper()
	encoded := webmfa.EncodeSecret(testEnrollment().Secret)
	if bytes.Contains(snapshotBytes, []byte(base64.StdEncoding.EncodeToString(testEnrollment().Secret))) || bytes.Contains(snapshotBytes, []byte(encoded)) || bytes.Contains(snapshotBytes, testEnrollment().Secret) {
		t.Fatal("snapshot carries the MFA secret")
	}
	path := filepath.Join(t.TempDir(), "snapshot.db")
	if err := os.WriteFile(path, snapshotBytes, 0600); err != nil {
		t.Fatal(err)
	}
	buckets, err := listSnapshotBuckets(path)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(buckets, webUIMFABucket) {
		t.Fatal("snapshot carries the MFA bucket")
	}
	if !slices.Contains(buckets, "history") {
		t.Fatalf("snapshot lost unrelated buckets: %v", buckets)
	}
}

func TestExportOmitsWebUIMFA(t *testing.T) {
	for _, tc := range []struct {
		name    string
		include func(string, os.FileInfo) bool
	}{
		{"backup", nil},
		{"support bundle", func(string, os.FileInfo) bool { return true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if err = db.PutWebUIMFA("operator", testEnrollment()); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(t.TempDir(), "export.csmbak")
			if _, err = db.Export(ExportOptions{StatePath: dir, DstPath: archive, IncludeFile: tc.include, Manifest: defaultManifest()}); err != nil {
				t.Fatal(err)
			}
			assertSnapshotHasNoMFA(t, archiveEntryBytes(t, archive, bboltSnapshotEntry))
			var man Manifest
			if err = json.Unmarshal(archiveEntryBytes(t, archive, manifestEntry), &man); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(man.BboltBuckets, webUIMFABucket) {
				t.Fatal("export manifest lists the MFA bucket")
			}
			if got, loadErr := db.LoadWebUIMFA(); loadErr != nil || len(got) != 1 {
				t.Fatalf("export touched the live enrollments: %v, %v", got, loadErr)
			}
		})
	}
}

// stateDBLeftovers names the preview and crash leftovers that can hold a raw
// copy of the state database next to it.
var stateDBLeftovers = []string{
	"csm.db.compact.tmp",
	".csm-restore-old-1234",
	".csm-restore-new-1234",
	".session-free-1234",
	".csm-backup-db-1234.snap",
}

func TestExportSkipsStateDBLeftovers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		include func(string, os.FileInfo) bool
	}{
		{"backup", nil},
		{"support bundle", func(string, os.FileInfo) bool { return true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if err = db.PutWebUIMFA("operator", testEnrollment()); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "csm.db"))
			if err != nil {
				t.Fatal(err)
			}
			encoded := []byte(webmfa.EncodeSecret(testEnrollment().Secret))
			if !bytes.Contains(raw, encoded) {
				t.Fatal("fixture copy does not carry the secret")
			}
			subdir := filepath.Join(dir, "archives")
			if err = os.Mkdir(subdir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"saved-copy", "csm-export-bbolt-1234.snap", ".csm-backup-db-1234.snap"} {
				if err = os.WriteFile(filepath.Join(subdir, name), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range stateDBLeftovers {
				if err = os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// A restore can also move a whole state subdirectory aside.
			oldDir := filepath.Join(dir, ".csm-restore-old-5678")
			if err = os.Mkdir(oldDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(oldDir, "csm.db"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "kept.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			other, openErr := bolt.Open(filepath.Join(dir, "other.db"), 0o600, nil)
			if openErr != nil {
				t.Fatal(openErr)
			}
			if closeErr := other.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			archive := filepath.Join(t.TempDir(), "export.csmbak")
			if _, err = db.Export(ExportOptions{StatePath: dir, DstPath: archive, IncludeFile: tc.include, Manifest: defaultManifest()}); err != nil {
				t.Fatal(err)
			}
			names := archiveEntryNames(t, archive)
			if !names[stateEntryPrefix+"kept.json"] || !names[stateEntryPrefix+"other.db"] {
				t.Fatalf("export dropped ordinary state: %v", names)
			}
			for name := range names {
				if strings.Contains(name, ".csm-restore-") || strings.Contains(name, "compact.tmp") || strings.Contains(name, ".session-free-") || strings.Contains(name, ".csm-backup-db-") {
					t.Errorf("export carries database leftover %s", name)
				}
			}
			assertArchiveHasNoMFASecret(t, archive)
		})
	}
}

// writeTornBoltFile writes a bbolt file whose metadata is intact and whose
// tree pages are zeroed, as a live database read mid-write can look.
func writeTornBoltFile(t *testing.T, path string) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{PageSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		b, createErr := tx.CreateBucket([]byte("spool"))
		if createErr != nil {
			return createErr
		}
		return b.Put([]byte("k"), []byte("v"))
	})
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw[2*4096:])
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExportSkipsUninspectableInput(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	torn := filepath.Join(dir, "phpanel-webhook.db")
	writeTornBoltFile(t, torn)
	f, err := os.Open(torn)
	if err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	_, inspectErr := isStateDatabaseCopy(f, info.Size())
	_ = f.Close()
	if inspectErr == nil {
		t.Fatal("fixture is not torn")
	}
	if err = os.WriteFile(filepath.Join(dir, "kept.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "export.csmbak")
	if _, err = db.Export(ExportOptions{StatePath: dir, DstPath: archive, Manifest: defaultManifest()}); err != nil {
		t.Fatalf("an uninspectable input failed the export: %v", err)
	}
	names := archiveEntryNames(t, archive)
	if names[stateEntryPrefix+"phpanel-webhook.db"] {
		t.Error("export carries an input it could not inspect")
	}
	if !names[stateEntryPrefix+"kept.json"] {
		t.Errorf("export dropped ordinary state: %v", names)
	}
}

// assertArchiveHasNoMFASecret scans the whole decompressed archive stream.
func assertArchiveHasNoMFASecret(t *testing.T, archive string) {
	t.Helper()
	in, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	zr, err := zstd.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	encoded := []byte(webmfa.EncodeSecret(testEnrollment().Secret))
	if bytes.Contains(plain, testEnrollment().Secret) || bytes.Contains(plain, encoded) || bytes.Contains(plain, []byte(base64.StdEncoding.EncodeToString(testEnrollment().Secret))) {
		t.Fatal("archive carries the MFA secret")
	}
}

func TestImportDropsWebUIMFA(t *testing.T) {
	statePath, rulesPath, archivePath, db, _, _, _ := mustExportSetup(t)
	if _, err := db.Export(ExportOptions{StatePath: statePath, RulesPath: rulesPath, DstPath: archivePath, Manifest: defaultManifest()}); err != nil {
		t.Fatal(err)
	}
	// An archive from a host or build that did not strip the bucket.
	carrierDir := t.TempDir()
	carrier, err := Open(carrierDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = carrier.PutWebUIMFA("operator", testEnrollment()); err != nil {
		t.Fatal(err)
	}
	if err = carrier.Close(); err != nil {
		t.Fatal(err)
	}
	carrierBytes, err := os.ReadFile(filepath.Join(carrierDir, "csm.db"))
	if err != nil {
		t.Fatal(err)
	}
	carrierHash := sha256.Sum256(carrierBytes)
	withMFA := filepath.Join(t.TempDir(), "with-mfa.csmbak")
	rewriteArchive(t, archivePath, withMFA, func(name string, data []byte) ([]byte, bool) {
		switch name {
		case manifestEntry:
			var man Manifest
			if decodeErr := json.Unmarshal(data, &man); decodeErr != nil {
				t.Fatal(decodeErr)
			}
			man.BboltSHA256 = hex.EncodeToString(carrierHash[:])
			man.BboltBuckets = append(man.BboltBuckets, webUIMFABucket)
			encoded, marshalErr := json.Marshal(man)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			return encoded, true
		case bboltSnapshotEntry:
			return carrierBytes, true
		default:
			return data, true
		}
	})

	restoredState := filepath.Join(t.TempDir(), "state")
	withScratch := filepath.Join(t.TempDir(), "with-scratch.csmbak")
	rewriteArchiveAppendingFile(t, withMFA, withScratch, "state/archives/.csm-backup-db-1234.snap", carrierBytes)
	result, err := Import(ImportOptions{SrcPath: withScratch, StatePath: restoredState, Only: "all", CurrentPlatform: defaultPlatform()})
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(filepath.Join(restoredState, "archives/.csm-backup-db-1234.snap")); !os.IsNotExist(statErr) {
		t.Error("restored a raw database snapshot")
	}
	if slices.Contains(result.BucketsRestored, webUIMFABucket) {
		t.Error("import reported the MFA bucket as restored")
	}
	restoredBytes, err := os.ReadFile(filepath.Join(restoredState, "csm.db"))
	if err != nil {
		t.Fatal(err)
	}
	assertSnapshotHasNoMFA(t, restoredBytes)
}

func TestDisarmWebUIMFASnapshotDropsOnlyEnrollments(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.PutWebUIMFA("operator", testEnrollment()); err != nil {
		t.Fatal(err)
	}
	err = db.bolt.Update(func(tx *bolt.Tx) error {
		b, createErr := tx.CreateBucketIfNotExists([]byte(browserSessionsBucket))
		if createErr != nil {
			return createErr
		}
		return b.Put([]byte("verifier"), []byte("kept"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "csm.db")
	if err = DisarmWebUIMFASnapshot(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	assertSnapshotHasNoMFA(t, raw)
	buckets, err := listSnapshotBuckets(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(buckets, browserSessionsBucket) {
		t.Fatalf("disarm dropped more than the MFA bucket: %v", buckets)
	}
}

func TestDisarmWebUIMFASnapshotLeavesUnenrolledSnapshotUntouched(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "csm.db")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = DisarmWebUIMFASnapshot(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("disarm rewrote a snapshot that never held an enrollment")
	}
}

func TestEnrollmentStorageUsesBase32(t *testing.T) {
	db := openTestDB(t)
	key, err := webmfa.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	e := webmfa.Enrollment{Secret: key, EnrolledAt: time.Now(), LastStep: 7}
	if err = db.PutWebUIMFA("ops", e); err != nil {
		t.Fatal(err)
	}
	err = db.bolt.View(func(tx *bolt.Tx) error {
		if !bytes.Contains(tx.Bucket([]byte(webUIMFABucket)).Get([]byte("ops")), []byte(webmfa.EncodeSecret(key))) {
			t.Error("stored enrollment lacks base32 secret")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadWebUIMFAUndecodableRecords(t *testing.T) {
	db := openTestDB(t)
	key, err := webmfa.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	old := map[string]any{"secret": key, "enrolled_at": time.Now(), "last_step": 7}
	err = db.bolt.Update(func(tx *bolt.Tx) error {
		b, createErr := tx.CreateBucketIfNotExists([]byte(webUIMFABucket))
		if createErr != nil {
			return createErr
		}
		for _, name := range []string{"legacy", "incomplete"} {
			raw, encodeErr := json.Marshal(old)
			if encodeErr != nil {
				return encodeErr
			}
			if putErr := b.Put([]byte(name), raw); putErr != nil {
				return putErr
			}
			delete(old, "last_step")
		}
		_, createErr = b.CreateBucket([]byte("nested"))
		return createErr
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.LoadWebUIMFA()
	if err != nil {
		t.Fatal(err)
	}
	if old, ok := got["legacy"]; !ok || len(old.Secret) != 0 || !old.EnrolledAt.IsZero() || old.LastStep != 0 {
		t.Error("record without a base32 secret did not load as a zero enrollment")
	}
	if broken, ok := got["incomplete"]; !ok || len(broken.Secret) != 0 {
		t.Error("record missing its replay state did not fail closed")
	}
	if removed, err := db.DeleteWebUIMFA("nested"); err != nil || !removed {
		t.Errorf("could not remove corrupt nested enrollment: %v, %v", removed, err)
	}
}
