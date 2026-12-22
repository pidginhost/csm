package checks

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestHtaccessConcurrentResponsesShareAttempt(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	path := responseFile(t, homes, "alice", ".htaccess", []byte("Options -Indexes\nSecRuleEngine Off\n")).FilePath
	scan, _ := AuditHtaccessFile(path)
	event, _ := AuditHtaccessFile(path)
	// Hold the first responder after admission while the other tries to
	// clean the same version. Both used to reserve and back up the file.
	original := storeQuarantineBackup
	t.Cleanup(func() { storeQuarantineBackup = original })
	var backups atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	storeQuarantineBackup = func(dst string, data []byte, meta QuarantineMeta, mode os.FileMode) error {
		if backups.Add(1) == 1 {
			close(started)
			<-release
		}
		return original(dst, data, meta, mode)
	}
	done := make(chan []alert.Finding, 1)
	go func() { done <- AutoCleanHtaccess(cfg, scan) }()
	select {
	case <-started:
	case <-done:
		t.Fatal("first responder never reached backup")
	}
	second := AutoCleanHtaccess(cfg, event)
	close(release)
	first := <-done
	if len(first) != 1 || len(second) != 0 || backups.Load() != 1 {
		t.Errorf("actions = %d then %d, backups = %d, want 1, 0, 1", len(first), len(second), backups.Load())
	}
	budget, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
	if err != nil || len(budget.Attempts) != 1 || budget.Attempts[0].Failed {
		t.Fatalf("want one completed attempt, got %+v, %v", budget, err)
	}
	assertResponseFile(t, path, []byte("Options -Indexes\n"))
}

func TestHtaccessScanHonorsSuppressedDirectives(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	const keep = "Options -Indexes\nSecRuleEngine Off\n"
	path := responseFile(t, homes, "alice", ".htaccess", []byte(keep+"ErrorDocument 404 https://example.org/oops\n")).FilePath
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: "htaccess_security_disabled", PathPattern: path}}); err != nil {
		t.Fatal(err)
	}
	runParallel(cfg, st, []namedCheck{{"htaccess", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		findings, _ := AuditHtaccessFile(path)
		return findings
	}}}, "deep", false)
	assertResponseFile(t, path, []byte(keep))
}

func TestHtaccessEditDuringReservation(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	const before = "ErrorDocument 404 https://example.org/before\n"
	const edited = "ErrorDocument 404 https://example.org/edited\n"
	path := responseFile(t, homes, "alice", ".htaccess", []byte(before)).FilePath
	scan, _ := AuditHtaccessFile(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	original := writeFileResponseState
	t.Cleanup(func() { writeFileResponseState = original })
	writeFileResponseState = func(dst string, mode os.FileMode, state any) error {
		writeFileResponseState = original
		if err := os.WriteFile(path, []byte(edited), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		return original(dst, mode, state)
	}
	if actions := AutoCleanHtaccess(cfg, scan); len(actions) != 0 {
		t.Errorf("acted on edited file: %+v", actions)
	}
	assertResponseFile(t, path, []byte(edited))
}

func TestHtaccessScheduledHandlerPreservesLaterRevision(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	path := responseFile(t, homes, "alice", ".htaccess", []byte("AddHandler x-custom .suspected\r\n")).FilePath
	var scan []alert.Finding
	scanHtaccess(context.Background(), filepath.Dir(path), 1, htaccessSuspiciousPatterns, htaccessSafePatterns, cfg, &scan)
	if countByCheck(scan, "htaccess_handler_abuse") != 1 {
		t.Fatal("expected a single scheduled handler report")
	}
	const edited = "Options -Indexes\nSecRuleEngine Off\n"
	if err := os.WriteFile(path, []byte(edited), 0600); err != nil {
		t.Fatal(err)
	}
	if actions := AutoCleanHtaccess(cfg, scan); len(actions) != 0 {
		t.Error("scheduled handler finding authorized a different edit")
	}
	assertResponseFile(t, path, []byte(edited))
}
