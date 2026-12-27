package emailav

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func setupTestSpool(t *testing.T, msgID string) (spoolDir string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, msgID+"-H"), []byte("test header data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, msgID+"-D"), []byte("test body data"), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestQuarantineMessage(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)

	q := NewQuarantine(qDir)
	q.allowedSpoolDirs = []string{spoolDir}
	result := &ScanResult{
		MessageID: msgID,
		Infected:  true,
		Findings:  []Finding{{Filename: "test.exe", Engine: "clamav", Signature: "Win.Trojan.Test", Severity: "critical"}},
		ScannedAt: time.Now(),
	}
	envelope := QuarantineEnvelope{
		From:      "attacker@evil.com",
		To:        []string{"user@domain.com"},
		Subject:   "Test malware",
		Direction: "inbound",
	}

	err := q.QuarantineMessage(msgID, spoolDir, result, envelope)
	if err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	// Verify spool files moved
	if _, statErr := os.Stat(filepath.Join(spoolDir, msgID+"-H")); !os.IsNotExist(statErr) {
		t.Error("spool -H file should have been moved")
	}
	if _, statErr := os.Stat(filepath.Join(spoolDir, msgID+"-D")); !os.IsNotExist(statErr) {
		t.Error("spool -D file should have been moved")
	}

	// Verify quarantine directory created
	msgDir := filepath.Join(qDir, msgID)
	if _, statErr := os.Stat(filepath.Join(msgDir, msgID+"-H")); statErr != nil {
		t.Errorf("quarantine -H file missing: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(msgDir, msgID+"-D")); statErr != nil {
		t.Errorf("quarantine -D file missing: %v", statErr)
	}

	// Verify metadata
	metaData, err := os.ReadFile(filepath.Join(msgDir, "metadata.json"))
	if err != nil {
		t.Fatalf("reading metadata: %v", err)
	}
	var meta QuarantineMetadata
	if err := json.Unmarshal(metaData, &meta); err != nil {
		t.Fatalf("parsing metadata: %v", err)
	}
	if meta.MessageID != msgID {
		t.Errorf("MessageID = %q, want %q", meta.MessageID, msgID)
	}
	if meta.From != "attacker@evil.com" {
		t.Errorf("From = %q, want %q", meta.From, "attacker@evil.com")
	}
}

func TestListMessages(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)

	// Quarantine two messages
	for _, id := range []string{"msg001-aaaaaa-AA", "msg002-bbbbbb-BB"} {
		spoolDir := setupTestSpool(t, id)
		q.allowedSpoolDirs = []string{spoolDir}
		result := &ScanResult{MessageID: id, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
		env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}
		if err := q.QuarantineMessage(id, spoolDir, result, env); err != nil {
			t.Fatalf("QuarantineMessage(%s): %v", id, err)
		}
	}

	msgs, err := q.ListMessages()
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(msgs) != 2 {
		t.Errorf("ListMessages = %d, want 2", len(msgs))
	}
}

func TestGetMessage(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}
	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	msg, err := q.GetMessage(msgID)
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if msg.MessageID != msgID {
		t.Errorf("MessageID = %q, want %q", msg.MessageID, msgID)
	}
}

func TestReleaseMessage(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}
	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	err := q.ReleaseMessage(msgID)
	if err != nil {
		t.Fatalf("ReleaseMessage: %v", err)
	}

	// Verify files moved back to spool
	if _, err := os.Stat(filepath.Join(spoolDir, msgID+"-H")); err != nil {
		t.Errorf("spool -H file should be restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, msgID+"-D")); err != nil {
		t.Errorf("spool -D file should be restored: %v", err)
	}

	// Verify quarantine directory removed
	if _, err := os.Stat(filepath.Join(qDir, msgID)); !os.IsNotExist(err) {
		t.Error("quarantine directory should be removed after release")
	}
}

// With split_spool_directory on (the cPanel default) Exim keeps a message in
// input/<c>, where c is the sixth character of both old and new-format IDs.
// Release must accept only that hash directory or the flat spool root.
func TestReleaseMessageSplitSpool(t *testing.T) {
	for _, msgID := range []string{"2jKPFm-000abc-1X", "2jKPFm-00000000abc-1XyZ"} {
		t.Run(msgID, func(t *testing.T) {
			testReleaseMessageSplitSpool(t, msgID)
		})
	}
}

func testReleaseMessageSplitSpool(t *testing.T, msgID string) {
	t.Helper()
	for _, tc := range []struct {
		name    string
		subdir  string
		symlink bool
		wantErr bool
	}{
		{name: "flat spool"},
		{name: "hash dir of the message", subdir: "m"},
		{name: "hash dir of another message", subdir: "x", wantErr: true},
		{name: "first ID character", subdir: "2", wantErr: true},
		{name: "last ID character", subdir: msgID[len(msgID)-1:], wantErr: true},
		{name: "hash prefix", subdir: "mm", wantErr: true},
		{name: "nested under hash", subdir: filepath.Join("m", "child"), wantErr: true},
		{name: "nested hash", subdir: filepath.Join("child", "m"), wantErr: true},
		{name: "hash symlink outside root", subdir: "m", symlink: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			spoolDir := filepath.Join(root, tc.subdir)
			if err := os.MkdirAll(spoolDir, 0750); err != nil {
				t.Fatal(err)
			}
			for _, suffix := range []string{"-H", "-D"} {
				if err := os.WriteFile(filepath.Join(spoolDir, msgID+suffix), []byte("spool"+suffix), 0600); err != nil {
					t.Fatal(err)
				}
			}
			q := NewQuarantine(filepath.Join(t.TempDir(), "quarantine", "email"))
			q.allowedSpoolDirs = []string{root}
			result := &ScanResult{MessageID: msgID, Infected: true}
			env := QuarantineEnvelope{From: "sender@example.com", To: []string{"recipient@example.com"}, Subject: "test", Direction: "inbound"}
			if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
				t.Fatalf("QuarantineMessage: %v", err)
			}
			msgDir := filepath.Join(q.baseDir, msgID)
			metaPath := filepath.Join(msgDir, "metadata.json")
			metadata, err := os.ReadFile(metaPath)
			if err != nil {
				t.Fatal(err)
			}
			if tc.symlink {
				if removeErr := os.Remove(spoolDir); removeErr != nil {
					t.Fatal(removeErr)
				}
				if linkErr := os.Symlink(t.TempDir(), spoolDir); linkErr != nil {
					t.Fatal(linkErr)
				}
			}

			err = q.ReleaseMessage(msgID)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "original spool directory is not trusted") {
					t.Fatalf("ReleaseMessage() = %v, want untrusted spool directory", err)
				}
				for _, suffix := range []string{"-H", "-D"} {
					data, readErr := os.ReadFile(filepath.Join(msgDir, msgID+suffix))
					if readErr != nil || string(data) != "spool"+suffix {
						t.Errorf("quarantine %s = %q, error=%v; want unchanged content", suffix, data, readErr)
					}
				}
				if data, readErr := os.ReadFile(metaPath); readErr != nil || string(data) != string(metadata) {
					t.Errorf("quarantine metadata changed or was lost: %v", readErr)
				}
				if entries, readErr := os.ReadDir(spoolDir); readErr != nil || len(entries) != 0 {
					t.Errorf("rejected spool destination should remain empty: entries=%v, error=%v", entries, readErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReleaseMessage: %v", err)
			}
			for _, suffix := range []string{"-H", "-D"} {
				data, readErr := os.ReadFile(filepath.Join(spoolDir, msgID+suffix))
				if readErr != nil || string(data) != "spool"+suffix {
					t.Errorf("spool %s = %q, error=%v; want restored content", suffix, data, readErr)
				}
			}
			if _, statErr := os.Stat(msgDir); !os.IsNotExist(statErr) {
				t.Errorf("quarantine directory should be removed after release: %v", statErr)
			}
		})
	}
}

func TestDeleteMessage(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}
	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	err := q.DeleteMessage(msgID)
	if err != nil {
		t.Fatalf("DeleteMessage: %v", err)
	}

	if _, err := os.Stat(filepath.Join(qDir, msgID)); !os.IsNotExist(err) {
		t.Error("quarantine directory should be removed after delete")
	}
}

func TestDeleteMessageDeletesOrphanedEntry(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "orphaned-message"
	msgDir := filepath.Join(qDir, msgID)
	if err := os.MkdirAll(msgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(msgDir, msgID+"-D"), []byte("body"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := q.DeleteMessage(msgID); err != nil {
		t.Fatalf("DeleteMessage: %v", err)
	}
	if _, err := os.Stat(msgDir); !os.IsNotExist(err) {
		t.Fatalf("orphaned quarantine entry should be removed, got %v", err)
	}
}

func TestDeleteMessageRejectsUnsafeMessageIDs(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)

	sentinel := filepath.Join(filepath.Dir(qDir), "keep.txt")
	if err := os.MkdirAll(qDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, msgID := range []string{"", ".", "..", "/", "../../keep.txt", `..\keep.txt`} {
		if err := q.DeleteMessage(msgID); err == nil {
			t.Fatalf("DeleteMessage(%q) = nil, want invalid message id error", msgID)
		}
		if _, err := os.Stat(qDir); err != nil {
			t.Fatalf("quarantine root was touched after %q: %v", msgID, err)
		}
		if _, err := os.Stat(sentinel); err != nil {
			t.Fatalf("DeleteMessage(%q) escaped baseDir and removed a sibling file", msgID)
		}
	}
}

func TestCleanExpired(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}
	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	// Backdate the metadata
	metaPath := filepath.Join(qDir, msgID, "metadata.json")
	metaData, readErr := os.ReadFile(metaPath)
	if readErr != nil {
		t.Fatalf("reading metadata: %v", readErr)
	}
	var meta QuarantineMetadata
	if unmarshalErr := json.Unmarshal(metaData, &meta); unmarshalErr != nil {
		t.Fatalf("parsing metadata: %v", unmarshalErr)
	}
	meta.QuarantinedAt = time.Now().Add(-31 * 24 * time.Hour) // 31 days ago
	updated, marshalErr := json.MarshalIndent(meta, "", "  ")
	if marshalErr != nil {
		t.Fatalf("marshaling metadata: %v", marshalErr)
	}
	if writeErr := os.WriteFile(metaPath, updated, 0600); writeErr != nil {
		t.Fatalf("writing metadata: %v", writeErr)
	}

	cleaned, cleanErr := q.CleanExpired(30 * 24 * time.Hour)
	if cleanErr != nil {
		t.Fatalf("CleanExpired: %v", cleanErr)
	}
	if cleaned != 1 {
		t.Errorf("CleanExpired = %d, want 1", cleaned)
	}

	if _, err := os.Stat(filepath.Join(qDir, msgID)); !os.IsNotExist(err) {
		t.Error("expired quarantine should be cleaned")
	}
}

func TestQuarantineMessageRollsBackOnMetadataWriteFailure(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	msgDir := filepath.Join(qDir, msgID)
	if err := os.MkdirAll(filepath.Join(msgDir, "metadata.json"), 0700); err != nil {
		t.Fatalf("creating blocking metadata dir: %v", err)
	}

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}

	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err == nil {
		t.Fatal("QuarantineMessage should fail when metadata.json is not writable")
	}

	if _, err := os.Stat(filepath.Join(spoolDir, msgID+"-H")); err != nil {
		t.Errorf("spool -H file should be restored after rollback: %v", err)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, msgID+"-D")); err != nil {
		t.Errorf("spool -D file should be restored after rollback: %v", err)
	}
}

func TestQuarantineMessageRollsBackOnUnexpectedMoveFailure(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	oldRename := moveFileRename
	moveFileRename = func(src, dst string) error {
		if filepath.Base(src) == msgID+"-D" {
			return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.EPERM}
		}
		return os.Rename(src, dst)
	}
	t.Cleanup(func() { moveFileRename = oldRename })

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}

	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err == nil {
		t.Fatal("QuarantineMessage should fail on unexpected spool move error")
	}
	if _, err := os.Stat(filepath.Join(spoolDir, msgID+"-H")); err != nil {
		t.Fatalf("spool -H file should be restored after rollback: %v", err)
	}
	if _, err := os.Stat(filepath.Join(spoolDir, msgID+"-D")); err != nil {
		t.Fatalf("spool -D file should remain in spool: %v", err)
	}
	if _, err := os.Stat(filepath.Join(qDir, msgID)); !os.IsNotExist(err) {
		t.Fatalf("quarantine directory should be removed after rollback, got %v", err)
	}
}

func TestReleaseMessageRejectsTamperedOriginalSpoolDir(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q.allowedSpoolDirs = []string{spoolDir}

	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	env := QuarantineEnvelope{From: "a@b.com", To: []string{"c@d.com"}, Subject: "test", Direction: "inbound"}
	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	metaPath := filepath.Join(qDir, msgID, "metadata.json")
	metaData, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("reading metadata: %v", err)
	}
	var meta QuarantineMetadata
	if umErr := json.Unmarshal(metaData, &meta); umErr != nil {
		t.Fatalf("parsing metadata: %v", umErr)
	}
	meta.OriginalSpoolDir = filepath.Join(t.TempDir(), "evil-spool")
	updated, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		t.Fatalf("marshaling metadata: %v", err)
	}
	if err := os.WriteFile(metaPath, updated, 0600); err != nil {
		t.Fatalf("writing metadata: %v", err)
	}

	if err := q.ReleaseMessage(msgID); err == nil {
		t.Fatal("ReleaseMessage() = nil error, want tampered metadata rejection")
	}
	if _, err := os.Stat(filepath.Join(qDir, msgID, msgID+"-H")); err != nil {
		t.Fatalf("quarantine -H file should remain in place: %v", err)
	}
}

// A path that fails to resolve (typically: directory does not exist on
// this host) must be rejected up front. The previous behaviour fell
// back to the unresolved literal, which would silently "match" an
// allowed-list entry that also did not exist on disk -- widening the
// trust boundary instead of narrowing it.
func TestValidateReleaseSpoolDirFailsClosedOnResolveError(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	q.allowedSpoolDirs = []string{missing}
	if got, err := q.validateReleaseSpoolDir(missing, "2jKPFm-000abc-1X"); err == nil {
		t.Errorf("validateReleaseSpoolDir(%q) = %q, nil error; want fail-closed on unresolved allowed path", missing, got)
	}
}

// Operator defaults that do not exist on this host (Debian ships only
// exim4, RHEL only exim) must silently skip without breaking releases
// for the installed default.
func TestValidateReleaseSpoolDirAcceptsRealDirEvenWhenSomeAllowedMissing(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	q := NewQuarantine(qDir)

	real := t.TempDir()
	q.allowedSpoolDirs = []string{
		"/var/spool/does-not-exist-on-this-host",
		real,
	}

	got, err := q.validateReleaseSpoolDir(real, "2jKPFm-000abc-1X")
	if err != nil {
		t.Fatalf("validateReleaseSpoolDir(%q) err = %v, want nil", real, err)
	}
	resolved, _ := filepath.EvalSymlinks(real)
	if got != resolved {
		t.Errorf("validateReleaseSpoolDir returned %q, want resolved %q", got, resolved)
	}
}

// An expired entry that cannot be removed must be reported, or the quarantine
// grows forever while the sweep claims success.
func TestCleanExpiredReportsEntriesItCouldNotRemove(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	base := t.TempDir()
	q := NewQuarantine(base)
	id := "stuck"
	dir := filepath.Join(base, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	meta := QuarantineMetadata{QuarantinedAt: time.Now().Add(-48 * time.Hour)}
	raw, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	cleaned, err := q.CleanExpired(24 * time.Hour)
	if err == nil {
		t.Fatal("CleanExpired returned no error for an entry it could not remove")
	}
	if cleaned != 0 {
		t.Fatalf("cleaned = %d, want 0", cleaned)
	}
}

// Each quarantined item reports the size of its -D file, read with stat when
// the item is read, so entries quarantined before the field existed have it
// too. A partial entry with no -D file reports 0.
func TestQuarantineItemSize(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	msgID := "2jKPFm-000abc-1X"
	spoolDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(spoolDir, msgID+"-H"), []byte("header"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, msgID+"-D"), []byte(strings.Repeat("b", 4321)), 0600); err != nil {
		t.Fatal(err)
	}
	q := NewQuarantine(qDir)
	q.allowedSpoolDirs = []string{spoolDir}
	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	if err := q.QuarantineMessage(msgID, spoolDir, result, QuarantineEnvelope{From: "a@example.com", To: []string{"b@example.net"}}); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	msgs, err := q.ListMessages()
	if err != nil || len(msgs) != 1 {
		t.Fatalf("ListMessages = %v, %v; want one message", msgs, err)
	}
	if msgs[0].Size != 4321 {
		t.Errorf("listed size = %d, want 4321", msgs[0].Size)
	}
	raw, err := json.Marshal(msgs[0])
	if err != nil || !strings.Contains(string(raw), `"size":4321`) {
		t.Errorf("item JSON = %s, %v; want size 4321", raw, err)
	}
	meta, err := q.GetMessage(msgID)
	if err != nil || meta.Size != 4321 {
		t.Errorf("GetMessage = %+v, %v; want size 4321", meta, err)
	}

	if err := os.Remove(filepath.Join(qDir, msgID, msgID+"-D")); err != nil {
		t.Fatal(err)
	}
	if meta, err := q.GetMessage(msgID); err != nil || meta.Size != 0 {
		t.Errorf("without a -D file: %+v, %v; want size 0", meta, err)
	}
}

// The subject is the sender's text and the web UI shows it, so it reads as
// the held forward copies' subjects do: encoded words decoded, control
// characters spaced, bidi and format characters dropped, and bounded. A
// sidecar written before this keeps its raw subject on disk and still reads
// clean.
func TestQuarantineSubjectReadsClean(t *testing.T) {
	qDir := filepath.Join(t.TempDir(), "quarantine", "email")
	msgID := "2jKPFm-000abc-1X"
	spoolDir := setupTestSpool(t, msgID)
	q := NewQuarantine(qDir)
	q.allowedSpoolDirs = []string{spoolDir}
	result := &ScanResult{MessageID: msgID, Infected: true, Findings: []Finding{{Filename: "f.exe", Engine: "clamav", Signature: "Sig", Severity: "critical"}}}
	raw := "=?UTF-8?B?w45uY8SDIG8=?= =?UTF-8?Q?_ofert=C4=83?=\tinvoice\u202efdp.exe\u200b " + strings.Repeat("x", 300)
	env := QuarantineEnvelope{From: "a@example.com", To: []string{"b@example.net"}, Subject: raw, Direction: "inbound"}
	if err := q.QuarantineMessage(msgID, spoolDir, result, env); err != nil {
		t.Fatalf("QuarantineMessage: %v", err)
	}

	want := "\u00cenc\u0103 o ofert\u0103 invoicefdp.exe " + strings.Repeat("x", 160-len([]rune("\u00cenc\u0103 o ofert\u0103 invoicefdp.exe ")))
	msgs, err := q.ListMessages()
	if err != nil || len(msgs) != 1 {
		t.Fatalf("ListMessages = %v, %v; want one message", msgs, err)
	}
	if msgs[0].Subject != want {
		t.Errorf("listed subject = %q, want %q", msgs[0].Subject, want)
	}
	meta, err := q.GetMessage(msgID)
	if err != nil || meta.Subject != want {
		t.Errorf("GetMessage subject = %q, %v; want %q", meta.Subject, err, want)
	}
}

// A released message keeps its ID and body, so the spool scan can tell the
// operator already decided on it. Nothing else may match the record.
func TestReleasedMessageIsRecognized(t *testing.T) {
	const id = "2jKPFm-000abc-1X"
	spool := setupTestSpool(t, id)
	q := NewQuarantine(filepath.Join(t.TempDir(), "quarantine", "email"))
	q.allowedSpoolDirs = []string{spool}
	released := func(msgID, content string) bool {
		t.Helper()
		path := filepath.Join(t.TempDir(), "body")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		return q.Released(msgID, filepath.Join(spool, msgID+"-H"), f)
	}
	for range 2 {
		if err := q.QuarantineMessage(id, spool, &ScanResult{Infected: true}, QuarantineEnvelope{}); err != nil {
			t.Fatal(err)
		}
		if err := q.ReleaseMessage(id); err != nil {
			t.Fatal(err)
		}
		if !released(id, "test body data") {
			t.Fatal("released message is not recognized")
		}
	}
	if released(id, "other body") || released("2jKPFm-000abd-1X", "test body data") {
		t.Fatal("release record matched another message")
	}
	if msgs, err := q.ListMessages(); err != nil || len(msgs) != 0 {
		t.Fatalf("release records are listed as messages: %+v, error=%v", msgs, err)
	}

	if _, err := q.CleanExpired(time.Hour); err != nil {
		t.Fatal(err)
	}
	if !released(id, "test body data") {
		t.Fatal("cleanup removed a recent release record")
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(q.baseDir, releasedDirName, id), old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CleanExpired(time.Hour); err != nil {
		t.Fatal(err)
	}
	if released(id, "test body data") {
		t.Fatal("cleanup kept an expired release record")
	}
}

// Every step of a release can fail. The message must then still be complete
// across quarantine and spool, and a second release must finish the job.
func TestReleaseFailureInAnyStepKeepsMessage(t *testing.T) {
	const id = "2jKPFm-000abc-1X"
	for _, step := range []string{"record", "body", "header"} {
		t.Run(step, func(t *testing.T) {
			spool := setupTestSpool(t, id)
			q := NewQuarantine(filepath.Join(t.TempDir(), "quarantine"))
			q.allowedSpoolDirs = []string{spool}
			if err := q.QuarantineMessage(id, spool, &ScanResult{Infected: true}, QuarantineEnvelope{}); err != nil {
				t.Fatal(err)
			}
			releasedDir := filepath.Join(q.baseDir, releasedDirName)
			oldRename := moveFileRename
			t.Cleanup(func() { moveFileRename = oldRename })
			if step == "record" {
				if err := os.WriteFile(releasedDir, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			moveFileRename = func(src, dst string) error {
				if (step == "body" && strings.HasSuffix(src, "-D")) || (step == "header" && strings.HasSuffix(src, "-H")) {
					return syscall.EIO
				}
				return oldRename(src, dst)
			}
			if err := q.ReleaseMessage(id); err == nil {
				t.Fatal("failed release reported success")
			}
			for suffix, want := range map[string]string{"-H": "test header data", "-D": "test body data"} {
				data, err := os.ReadFile(filepath.Join(q.baseDir, id, id+suffix))
				if os.IsNotExist(err) {
					data, err = os.ReadFile(filepath.Join(spool, id+suffix))
				}
				if err != nil || string(data) != want {
					t.Fatalf("%s lost: %q, error=%v", suffix, data, err)
				}
			}
			if _, err := q.GetMessage(id); err != nil {
				t.Fatalf("failed release lost metadata: %v", err)
			}

			moveFileRename = oldRename
			if step == "record" {
				if err := os.Remove(releasedDir); err != nil {
					t.Fatal(err)
				}
			}
			if err := q.ReleaseMessage(id); err != nil {
				t.Fatalf("second release: %v", err)
			}
			body, err := os.Open(filepath.Join(spool, id+"-D"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = body.Close() }()
			if _, err := os.Stat(filepath.Join(spool, id+"-H")); err != nil || !q.Released(id, filepath.Join(spool, id+"-H"), body) {
				t.Fatalf("message not back in the queue as released: %v", err)
			}
		})
	}
}

// A crash between creating the entry and writing its metadata leaves an empty
// directory. The message is still queued and must go to quarantine next time.
func TestQuarantineRecoversFromUnfinishedEntry(t *testing.T) {
	const msgID = "2jKPFm-000abc-1X"
	result := &ScanResult{MessageID: msgID, Infected: true}
	kept := func(t *testing.T, dir string) {
		t.Helper()
		for _, suffix := range []string{"-H", "-D"} {
			if _, err := os.Stat(filepath.Join(dir, msgID+suffix)); err != nil {
				t.Errorf("message file lost: %v", err)
			}
		}
	}

	t.Run("empty directory", func(t *testing.T) {
		base := t.TempDir()
		q, spool := NewQuarantine(base), setupTestSpool(t, msgID)
		if err := os.Mkdir(filepath.Join(base, msgID), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := q.QuarantineMessage(msgID, spool, result, QuarantineEnvelope{}); err != nil {
			t.Fatal(err)
		}
		kept(t, filepath.Join(base, msgID))
	})

	t.Run("directory with recovery files", func(t *testing.T) {
		base := t.TempDir()
		q, spool := NewQuarantine(base), setupTestSpool(t, msgID)
		body := filepath.Join(base, msgID, msgID+"-D")
		if err := os.Mkdir(filepath.Dir(body), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(body, []byte("earlier"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := q.QuarantineMessage(msgID, spool, result, QuarantineEnvelope{}); err == nil {
			t.Fatal("an entry with recovery files was reused")
		}
		kept(t, spool)
		if got, err := os.ReadFile(body); err != nil || string(got) != "earlier" {
			t.Fatalf("recovery file is now %q, %v", got, err)
		}
	})

	t.Run("root sync fails", func(t *testing.T) {
		base := t.TempDir()
		q, spool := NewQuarantine(base), setupTestSpool(t, msgID)
		previous := syncQuarantineRoot
		t.Cleanup(func() { syncQuarantineRoot = previous })
		syncQuarantineRoot = func(string) error { return syscall.EIO }
		if err := q.QuarantineMessage(msgID, spool, result, QuarantineEnvelope{}); err == nil {
			t.Fatal("a failed sync was reported as success")
		}
		kept(t, spool)
		if _, err := os.Stat(filepath.Join(base, msgID)); !os.IsNotExist(err) {
			t.Fatalf("the unfinished entry stays behind: %v", err)
		}
	})

	// Exim can open one message twice, so two workers can hold it at once.
	t.Run("two workers", func(t *testing.T) {
		for range 50 {
			base := t.TempDir()
			q, spool := NewQuarantine(base), setupTestSpool(t, msgID)
			if err := os.Mkdir(filepath.Join(base, msgID), 0o700); err != nil {
				t.Fatal(err)
			}
			errs := make(chan error, 2)
			for range 2 {
				go func() { errs <- q.QuarantineMessage(msgID, spool, result, QuarantineEnvelope{}) }()
			}
			first, second := <-errs, <-errs
			if (first == nil) == (second == nil) {
				t.Fatalf("want one winner, got %v and %v", first, second)
			}
			kept(t, filepath.Join(base, msgID))
		}
	})
}

// Retention removes an old entry that lost its metadata, unless it still
// holds part of a message.
func TestCleanExpiredRemovesUnfinishedEntries(t *testing.T) {
	base := t.TempDir()
	q := NewQuarantine(base)
	old := time.Now().Add(-48 * time.Hour)
	for name, file := range map[string]string{
		"old-empty": "", "old-cut-metadata": "metadata.json", "new-empty": "",
		"old-body": "old-body-D", "old-header": "old-header-H", ".released": "",
	} {
		dir := filepath.Join(base, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if file != "" {
			if err := os.WriteFile(filepath.Join(dir, file), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if !strings.HasPrefix(name, "new-") {
			if err := os.Chtimes(dir, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	cleaned, err := q.CleanExpired(24 * time.Hour)
	if err != nil || cleaned != 2 {
		t.Fatalf("cleaned %d, %v, want 2", cleaned, err)
	}
	for name, want := range map[string]bool{
		"old-empty": false, "old-cut-metadata": false,
		"new-empty": true, "old-body": true, "old-header": true, ".released": true,
	} {
		if _, err := os.Stat(filepath.Join(base, name)); (err == nil) != want {
			t.Errorf("%s: kept = %v, want %v", name, err == nil, want)
		}
	}
}

// A release that failed between body and header leaves the only header in the
// quarantine. Retention keeps it while the body waits in the queue, and a later
// release still works.
func TestCleanExpiredKeepsUnfinishedRelease(t *testing.T) {
	const id = "2jKPFm-000abc-1X"
	spool := setupTestSpool(t, id)
	q := NewQuarantine(filepath.Join(t.TempDir(), "quarantine"))
	q.allowedSpoolDirs = []string{spool}
	if err := q.QuarantineMessage(id, spool, &ScanResult{Infected: true}, QuarantineEnvelope{}); err != nil {
		t.Fatal(err)
	}
	oldRename := moveFileRename
	t.Cleanup(func() { moveFileRename = oldRename })
	moveFileRename = func(src, dst string) error {
		if strings.HasSuffix(src, "-H") {
			return syscall.EIO
		}
		return oldRename(src, dst)
	}
	if err := q.ReleaseMessage(id); err == nil {
		t.Fatal("failed release reported success")
	}
	moveFileRename = oldRename

	// A negative age makes everything written so far expired.
	cleaned, err := q.CleanExpired(-time.Hour)
	if cleaned != 0 || err == nil || !strings.Contains(err.Error(), id) {
		t.Fatalf("CleanExpired = %d, %v, want the unfinished release kept and reported", cleaned, err)
	}
	if err = q.ReleaseMessage(id); err != nil {
		t.Fatalf("second release: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(spool, id+"-H"))
	if err != nil || string(data) != "test header data" {
		t.Fatalf("header not back in the queue: %q, %v", data, err)
	}
	body, err := os.Open(filepath.Join(spool, id+"-D"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = body.Close() }()
	if !q.Released(id, filepath.Join(spool, id+"-H"), body) {
		t.Fatal("the release record expired before the release finished")
	}
	if _, err := q.CleanExpired(-time.Hour); err != nil || q.Released(id, filepath.Join(spool, id+"-H"), body) {
		t.Fatalf("release record kept after the release finished: %v", err)
	}
}

// Once the body has left the queue the header is of no use any more.
func TestCleanExpiredRemovesHeaderWithoutQueuedBody(t *testing.T) {
	const id = "2jKPFm-000abc-1X"
	spool := setupTestSpool(t, id)
	q := NewQuarantine(filepath.Join(t.TempDir(), "quarantine"))
	if err := q.QuarantineMessage(id, spool, &ScanResult{Infected: true}, QuarantineEnvelope{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(q.baseDir, id, id+"-D")); err != nil {
		t.Fatal(err)
	}
	if cleaned, err := q.CleanExpired(-time.Hour); cleaned != 1 || err != nil {
		t.Fatalf("CleanExpired = %d, %v, want the entry removed", cleaned, err)
	}
}
