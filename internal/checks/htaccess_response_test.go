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

func TestHtaccessRetryAfterResponsePanic(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	path := responseFile(t, homes, "alice", ".htaccess", []byte("Options -Indexes\nSecRuleEngine Off\n")).FilePath
	findings, _ := AuditHtaccessFile(path)
	func() {
		now := fileResponseNow
		defer func() {
			fileResponseNow = now
			if recover() != "reservation panic" {
				t.Fatal("expected panic entering the response budget")
			}
		}()
		fileResponseNow = func() time.Time { panic("reservation panic") }
		AutoCleanHtaccess(cfg, findings)
	}()
	retry, _ := AuditHtaccessFile(path)
	if actions := AutoCleanHtaccess(cfg, retry); len(actions) != 1 {
		t.Fatalf("same version still busy after panic: %+v", actions)
	}
	assertResponseFile(t, path, []byte("Options -Indexes\n"))
}

func TestHtaccessConcurrentPreflightChargesOnce(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	path := responseFile(t, homes, "alice", ".htaccess", []byte("Options -Indexes\nSecRuleEngine Off\n")).FilePath
	scan, _ := AuditHtaccessFile(path)
	event, _ := AuditHtaccessFile(path)
	// Let dispatch finish while the scan checks the directives it just read.
	var dispatched bool
	var actions []alert.Finding
	scanActions := AutoCleanHtaccessWithPolicy(cfg, scan, func(f alert.Finding) bool {
		if !dispatched && f.Check == "htaccess_handler_abuse" {
			dispatched = true
			actions = AutoCleanHtaccess(cfg, event)
		}
		return true
	})
	if !dispatched || len(actions)+len(scanActions) != 1 {
		t.Fatalf("expected one response across both callers, got %v and %v", actions, scanActions)
	}
	budget, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
	if err != nil || len(budget.Attempts) != 1 {
		t.Fatalf("want one attempt, got %+v, %v", budget, err)
	}
	assertResponseFile(t, path, []byte("Options -Indexes\n"))
}

func TestHtaccessPreflightRejectsReplacedParent(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	path := responseFile(t, homes, "alice", ".htaccess", []byte("SecRuleEngine Off\n")).FilePath
	findings, _ := AuditHtaccessFile(path)
	dir := filepath.Dir(path)
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+".old", dir); err != nil {
		t.Fatal(err)
	}
	if actions := AutoCleanHtaccess(cfg, findings); len(actions) != 0 {
		t.Fatalf("unexpected actions through a symlink: %+v", actions)
	}
	budget, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
	if err != nil || len(budget.Attempts) != 0 {
		t.Fatalf("aliased file reached the budget: %+v, %v", budget, err)
	}
	assertResponseFile(t, path, []byte("SecRuleEngine Off\n"))
}

func TestHtaccessRestoreCancelledDuringReservation(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	content := []byte("Options -Indexes\nSecRuleEngine Off\n")
	path := responseFile(t, homes, "alice", ".htaccess", content).FilePath
	if result := (SiteTarget{}).CleanHtaccessFile(path); !result.Success {
		t.Fatal(result.Error)
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	write := writeFileResponseState
	t.Cleanup(func() { writeFileResponseState = write })
	cancelled := false
	writeFileResponseState = func(statePath string, mode os.FileMode, data any) error {
		ForgetRemovedFile(path)
		cancelled = true
		return write(statePath, mode, data)
	}
	if got := AutoCleanHtaccess(cfg, []alert.Finding{restoredFinding(path)}); !cancelled || len(got) != 0 {
		t.Fatalf("cancelled = %v, actions = %+v", cancelled, got)
	}
	assertResponseFile(t, path, content)
}

func TestHtaccessAliasCannotMaskCanonicalReport(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	path := responseFile(t, homes, "alice", ".htaccess", []byte("Options -Indexes\nSecRuleEngine Off\n")).FilePath
	findings := []alert.Finding{
		{Check: "htaccess_security_disabled", FilePath: filepath.Dir(path) + "/./.htaccess"},
		{Check: "htaccess_security_disabled", FilePath: path},
	}
	if actions := AutoCleanHtaccess(cfg, findings); len(actions) != 1 || actions[0].RemediationStatus != "cleaned" {
		t.Fatalf("expected one cleanup, got %+v", actions)
	}
	assertResponseFile(t, path, []byte("Options -Indexes\n"))
}
