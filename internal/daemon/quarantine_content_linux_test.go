//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

const quarantineShell = `<?php system($_POST['command']);`

func quarantineMonitor(t *testing.T) (*FileMonitor, string) {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
	cfg := &config.Config{StatePath: root}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	cfg.AutoResponse.DryRun = new(false)
	return &FileMonitor{cfg: cfg, alertCh: make(chan alert.Finding, 64)}, root
}

func TestRealtimeQuarantineAfterModeChange(t *testing.T) {
	fm, root := quarantineMonitor(t)
	path := filepath.Join(root, "a.php")
	if err := os.WriteFile(path, []byte(quarantineShell), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := inlineQuarantineConfirmedPHP
	t.Cleanup(func() { inlineQuarantineConfirmedPHP = prev })
	inlineQuarantineConfirmedPHP = func(cfg *config.Config, f *alert.Finding, p string, data []byte, scanned os.FileInfo, fd int) (string, bool, *alert.Finding) {
		if err := os.Chmod(path, 0o640); err != nil {
			t.Error(err)
		}
		return prev(cfg, f, p, data, scanned, fd)
	}
	if !fm.checkPHPContent(openRawFd(t, path), path, "") {
		t.Fatal("not detected")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("not moved: %v", err)
	}
}

func TestVersionedReadIgnoresAttributes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.php")
	if err := os.WriteFile(path, []byte(quarantineShell), 0o600); err != nil {
		t.Fatal(err)
	}
	mode := os.FileMode(0o600)
	stat := func(fd int) os.FileInfo {
		mode ^= 0o40
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return scannedIdentity(fd)
	}
	data, scanned := readVersionedFromFd(openRawFd(t, path), 4096, stat)
	if string(data) != quarantineShell || scanned == nil {
		t.Fatalf("read %q, identity %v", data, scanned)
	}
}

// Content decides, whatever the attributes are.
func TestRealtimeResponseDecidesOnContent(t *testing.T) {
	for range 10 {
		fm, root := quarantineMonitor(t)
		path, back := filepath.Join(root, "a.php"), filepath.Join(root, "back.php")
		for name, body := range map[string]string{path: quarantineShell, back: restoredPayload} {
			if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		stubRemovedFileAt(t, map[string]checks.RemovedFile{back: removalOf(back, restoredPayload, 1)})
		fd, backFD := openRawFd(t, path), openRawFd(t, back)
		var quit atomic.Bool
		started, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; !quit.Load(); i++ {
				_ = os.Chmod(path, 0o600+os.FileMode(i%2)*0o40)
				_ = os.Chmod(back, 0o600+os.FileMode(i%2)*0o40)
				if i == 10 {
					close(started)
				}
			}
		}()
		<-started
		detected := fm.checkPHPContent(fd, path, "")
		reported := fm.checkRemovedFileRestored(fileEvent{path: back, fd: backFD, pid: writerPID}, "")
		quit.Store(true)
		<-done
		if _, err := os.Lstat(path); !detected || !reported || !os.IsNotExist(err) {
			t.Fatalf("detected=%t reported=%t, file: %v", detected, reported, err)
		}
	}
}

func TestVersionedReadNeedsTheSameSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.php")
	if err := os.WriteFile(path, []byte(quarantineShell+"tail"), 0o600); err != nil {
		t.Fatal(err)
	}
	size := int64(len(quarantineShell) + 4)
	stat := func(fd int) os.FileInfo {
		size++
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
		return scannedIdentity(fd)
	}
	data, scanned := readVersionedFromFd(openRawFd(t, path), len(quarantineShell), stat)
	if string(data) != quarantineShell || scanned != nil {
		t.Fatalf("read %q, identity %v", data, scanned)
	}
}

// Only the removed bytes are reported as written back.
func TestWrittenBackFileHasTheRemovedSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.php")
	if err := os.WriteFile(path, []byte(restoredPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	stubRemovedFileAt(t, map[string]checks.RemovedFile{path: removalOf(path, restoredPayload, 1)})
	prev := hashRemovedFile
	t.Cleanup(func() { hashRemovedFile = prev })
	hashRemovedFile = func(fd int, prefix []byte, size int64) string {
		digest := prev(fd, prefix, size)
		if err := os.WriteFile(path, []byte(restoredPayload+"more"), 0o600); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	ch := make(chan alert.Finding, 1)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	if fm.checkRemovedFileRestored(fileEvent{path: path, fd: openRawFd(t, path), pid: writerPID}, "") || len(ch) != 0 {
		t.Fatal("reported a file of another size")
	}
}

func TestWrittenBackFileNeedsARecordedDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.php")
	if err := os.WriteFile(path, []byte(restoredPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	removed := removalOf(path, restoredPayload, 1)
	removed.SHA256 = ""
	stubRemovedFileAt(t, map[string]checks.RemovedFile{path: removed})
	prev := hashRemovedFile
	t.Cleanup(func() { hashRemovedFile = prev })
	hashRemovedFile = func(int, []byte, int64) string {
		t.Fatal("hashed a file without a recorded digest")
		return ""
	}
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: make(chan alert.Finding, 1)}
	if fm.checkRemovedFileRestored(fileEvent{path: path, fd: openRawFd(t, path), pid: writerPID}, "") {
		t.Fatal("reported an unhashed removal")
	}
}
