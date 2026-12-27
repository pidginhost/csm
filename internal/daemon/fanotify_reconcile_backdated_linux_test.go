//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

// passFileClock moves a synctest bubble, whose clock starts in the past, well
// beyond the kernel's timestamps on path, so sleeping in the bubble ages the
// file by both of its clocks.
func passFileClock(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(platform.FileChanged(info)) + time.Hour)
}

// The account sets a file's modification time, so recovery must not take an
// old one as proof that the dropped write was not this file.
func TestReconcileDropsScansBackdatedFile(t *testing.T) {
	dir := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(dir, time.Minute)
	ch := make(chan alert.Finding, 32)
	fm.alertCh = ch
	path := filepath.Join(dir, "x.php")
	if err := os.WriteFile(path, []byte("<?php system($_POST['c']);"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	fm.recordDroppedDir(path)
	fm.reconcileDrops()
	if got := drainChecks(ch); got["webshell_content_realtime"] != alert.Critical {
		t.Fatalf("findings = %v, want the file written just now scanned despite its old mtime", got)
	}
}
