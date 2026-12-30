//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/signatures"
)

// Realtime reports a small packed file twice, as obfuscated PHP and as a rule
// match, and confirms neither. The file must still reach the scheduled
// analysis and its response.
func TestRealtimeFindingsOfOneFileReachTheResponse(t *testing.T) {
	previous := signatures.SetGlobal(signatures.NewScanner(filepath.Join("..", "..", "configs")))
	t.Cleanup(func() { signatures.SetGlobal(previous) })
	cfg, _ := emailRepeatSetup(t)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	defer restore()
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	homes := filepath.Join(root, "home")
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{homes}))
	t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
	path := filepath.Join(homes, "alice", "public_html", "news.php")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Escaped base64 of a statement that prints one digit.
	escaped := `"\x5a" . "\x57" . "\x4e" . "\x6f" . "\x62" . "\x79" . "\x41" . "\x78" . "\x4f" . "\x79" . "\x41" . "\x67" . ` +
		`"\x49" . "\x43" . "\x41" . "\x67" . "\x49" . "\x43" . "\x41" . "\x67" . "\x49" . "\x41" . "\x3d" . "\x3d"`
	payload := "<?php\nfunction sample_title() { return \"Sample\"; }\neval(base64_decode(" + escaped + "));\n"
	if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}

	ch := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: cfg, alertCh: ch}
	fm.checkPHPContent(openRawFd(t, path), path, "")
	var batch []alert.Finding
	var reported []string
	for len(ch) > 0 {
		f := <-ch
		batch = append(batch, f)
		reported = append(reported, f.Check)
	}
	names := strings.Join(reported, " ")
	if !strings.Contains(names, "obfuscated_php_realtime") || !strings.Contains(names, "signature_match_realtime") {
		t.Fatalf("realtime reported %q, want both checks", names)
	}
	d := openRepeatDaemon(t, cfg)
	startPHPEscalationWorker(t, d)
	d.dispatchBatch(batch)
	d.dispatchBatch([]alert.Finding{receivePHPEscalation(t, d)})
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the packed file is still in place: %v", err)
	}
}
