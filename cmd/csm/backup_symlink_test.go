package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A source directory can be a link to a larger volume; its files are the
// backup, and a file that is itself a link is named rather than lost quietly.
func TestBackupArchiveFollowsLinkedSourceDirs(t *testing.T) {
	dir := t.TempDir()
	links := map[string]string{"state": "", "conf.d": "", "learning": ""}
	for name := range links {
		target := filepath.Join(dir, "volume", name)
		if err := os.MkdirAll(filepath.Join(target, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, "sub", "file.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		links[name] = filepath.Join(dir, name)
		if err := os.Symlink(target, links[name]); err != nil {
			t.Fatal(err)
		}
	}
	createBackupTestDB(t, links["state"])
	if err := os.Symlink(filepath.Join(dir, "profile.yaml"), filepath.Join(links["conf.d"], "20.yaml")); err != nil {
		t.Fatal(err)
	}

	// The output sits inside the linked state directory and must stay out.
	out := filepath.Join(links["state"], "backup.tar.gz")
	src := BackupSources{ConfDir: links["conf.d"], StateDir: links["state"], LearningDir: links["learning"]}
	stderr := captureStderr(t, func() {
		for range 2 { // the second run also finds the first archive in place
			if err := WriteBackupArchive(out, src); err != nil {
				t.Fatal(err)
			}
		}
	})

	got := tarNames(t, out)
	for _, want := range []string{"state/sub/file.json", "state/csm.db", "conf.d/sub/file.json", learningArchiveDir + "/sub/file.json"} {
		if !got[want] {
			t.Errorf("archive lacks %s: %v", want, got)
		}
	}
	for name := range got {
		if strings.Contains(name, "backup") {
			t.Errorf("archive holds its own working file %s", name)
		}
	}
	if !strings.Contains(stderr, "conf.d/20.yaml") {
		t.Errorf("stderr %q does not name the skipped link", stderr)
	}
}

func TestBackupArchiveRefusesDanglingSourceDir(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "conf.d")
	if err := os.Symlink(filepath.Join(dir, "unmounted"), link); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "backup.tar.gz")
	if err := WriteBackupArchive(out, BackupSources{ConfDir: link}); err == nil || !strings.Contains(err.Error(), link) {
		t.Fatalf("error = %v, want one naming %s", err, link)
	}
	if err := WriteBackupArchive(out, BackupSources{ConfDir: filepath.Join(dir, "absent")}); err != nil {
		t.Fatalf("missing source: %v", err)
	}
}
