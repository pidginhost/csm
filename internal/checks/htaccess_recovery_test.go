package checks

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

func TestHtaccessRecoveryFailureBudget(t *testing.T) {
	for _, tc := range []struct {
		name           string
		storageFailure bool
	}{
		{"two concurrent edits", false},
		{"exchange failed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, homes := fileResponseFixture(t, "  max_file_action_failures_per_hour: 1\n")
			t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
			sink := withActionSink(t)
			const original = "Options -Indexes\nSecRuleEngine Off\n"
			const first = "# first edit\n"
			const last = "# later edit\n"
			path := responseFile(t, homes, "alice", ".htaccess", []byte(original)).FilePath
			findings, _ := AuditHtaccessFile(path)
			exchange := exchangeLoaderFile
			t.Cleanup(func() { exchangeLoaderFile = exchange })
			exchangeLoaderFile = func(from *safepath.Dir, staged string, to *safepath.Dir, target string) error {
				if tc.storageFailure {
					return syscall.EIO
				}
				if err := os.WriteFile(path, []byte(first), 0600); err != nil {
					return err
				}
				if err := exchange(from, staged, to, target); err != nil {
					return err
				}
				return os.WriteFile(path, []byte(last), 0600)
			}
			actions := AutoCleanHtaccess(cfg, findings)
			if len(sink.records) != 1 || sink.records[0].Op != "respond.clean_file" || sink.records[0].Result != actionlog.Failed {
				t.Fatalf("missing interrupted clean record: %+v", sink.records)
			}
			rec := sink.records[0]
			assertResponseFile(t, rec.RecoveryPath, []byte(original))
			if len(actions) == 0 || actions[0].Check != "auto_response" || actions[0].Severity != alert.Warning || actions[0].Details != rec.Error {
				t.Fatalf("missing recovery warning: %+v", actions)
			}
			if tc.storageFailure {
				assertResponseFile(t, path, []byte(original))
				if !strings.Contains(rec.Error, syscall.EIO.Error()) || len(actions) != 2 || responsePauses(actions) != 1 {
					t.Fatalf("storage failure did not pause response: %+v", actions)
				}
			} else {
				assertResponseFile(t, path, []byte(last))
				recovery, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*", "replacement"))
				if err != nil || len(recovery) != 1 || !strings.Contains(rec.Error, filepath.Dir(recovery[0])) {
					t.Fatalf("missing recovery location: %q, %v, %v", rec.Error, recovery, err)
				}
				assertResponseFile(t, recovery[0], []byte(first))
				if len(actions) != 1 {
					t.Errorf("outside edit triggered an extra response: %+v", actions)
				}
			}
			budget, err := readFileResponseState(filepath.Join(cfg.StatePath, fileResponseStateName), time.Now())
			if err != nil || len(budget.Attempts) != 1 || budget.Attempts[0].Pending || budget.Attempts[0].Failed != tc.storageFailure {
				t.Fatalf("expected one completed attempt, failed=%t, got %+v, %v", tc.storageFailure, budget, err)
			}
		})
	}
}
