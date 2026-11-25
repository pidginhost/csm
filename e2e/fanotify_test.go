//go:build integration

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/daemon"
)

// Other accounts on the cPanel host can produce findings during either test.
func waitForFileFinding(ch <-chan alert.Finding, path string, timeout time.Duration) (alert.Finding, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case finding := <-ch:
			if finding.FilePath == path || strings.Contains(finding.Message, path) {
				return finding, true
			}
		case <-timer.C:
			return alert.Finding{}, false
		}
	}
}

func TestWaitForFileFinding(t *testing.T) {
	ch := make(chan alert.Finding, 2)
	ch <- alert.Finding{FilePath: "unrelated.php"}
	if _, found := waitForFileFinding(ch, "sample.php", 5*time.Millisecond); found {
		t.Fatal("another file's activity failed the negative control")
	}
	ch <- alert.Finding{Message: "detected sample.php", Severity: alert.Critical}
	if finding, found := waitForFileFinding(ch, "sample.php", time.Second); !found || finding.Severity != alert.Critical {
		t.Fatal("missed the seeded file's finding")
	}
}

func TestFanotifyDetectsPHPWrite(t *testing.T) {
	// Fanotify watches /home, /tmp, /dev/shm by default.
	// Write a suspicious PHP file under /tmp to trigger detection.
	ch := make(chan alert.Finding, 50)
	cfg := &config.Config{}

	fm, err := daemon.NewFileMonitor(cfg, ch)
	if err != nil {
		t.Fatalf("NewFileMonitor: %v", err)
	}

	stopCh := make(chan struct{})
	go fm.Run(stopCh)
	defer func() {
		close(stopCh)
		fm.Stop()
	}()

	// Give fanotify a moment to set up watches
	time.Sleep(500 * time.Millisecond)

	// Write a suspicious PHP file under /tmp (monitored by default)
	phpPath := filepath.Join(t.TempDir(), "csm-integ-webshell-test.php")
	phpContent := []byte("<?php system($_GET['cmd']); ?>")
	if err := os.WriteFile(phpPath, phpContent, 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	finding, found := waitForFileFinding(ch, phpPath, 10*time.Second)
	if !found {
		t.Fatal("no alert received within 10s for the seeded webshell")
	}
	if finding.Severity != alert.Critical {
		t.Fatalf("seeded webshell severity = %v, want critical", finding.Severity)
	}
}

func TestFanotifyIgnoresNonPHP(t *testing.T) {
	ch := make(chan alert.Finding, 50)
	cfg := &config.Config{}

	fm, err := daemon.NewFileMonitor(cfg, ch)
	if err != nil {
		t.Fatalf("NewFileMonitor: %v", err)
	}

	stopCh := make(chan struct{})
	go fm.Run(stopCh)
	defer func() {
		close(stopCh)
		fm.Stop()
	}()

	time.Sleep(500 * time.Millisecond)

	// Write a non-PHP file under /tmp — should not trigger alert
	txtPath := filepath.Join(t.TempDir(), "csm-integ-test-readme.txt")
	if err := os.WriteFile(txtPath, []byte("just text"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if finding, found := waitForFileFinding(ch, txtPath, 2*time.Second); found {
		t.Errorf("non-PHP should not trigger alert, got: %+v", finding)
	}
}

func TestSpoolWatcherCreateAndStop(t *testing.T) {
	ch := make(chan alert.Finding, 50)
	cfg := &config.Config{StatePath: t.TempDir()}
	spoolRoot := "/var/spool/exim"
	spoolInput := spoolRoot + "/input"
	_, rootErr := os.Stat(spoolRoot)
	_, inputErr := os.Stat(spoolInput)
	if err := os.MkdirAll(spoolInput, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if os.IsNotExist(inputErr) {
			_ = os.RemoveAll(spoolInput)
		}
		if os.IsNotExist(rootErr) {
			_ = os.Remove(spoolRoot)
		}
	})

	sw, err := daemon.NewSpoolWatcher(cfg, ch, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("SpoolWatcher unavailable on integration host: %v", err)
	}
	if sw == nil {
		t.Fatal("SpoolWatcher returned nil")
	}

	// Just verify it can be created and stopped without panic
	sw.Stop()
}
