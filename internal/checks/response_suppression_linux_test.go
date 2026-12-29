//go:build linux

package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// suppressionCases runs a response with no rule for the file, with a rule for
// it and with rules nobody can read.
func suppressionCases(t *testing.T, run func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), kept, unreadable bool)) {
	t.Helper()
	for _, name := range []string{"other file", "suppressed", "unreadable"} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{StatePath: t.TempDir()}
			cfg.AutoResponse.Enabled = true
			dryRun := false
			cfg.AutoResponse.DryRun = &dryRun
			st := storeForConfig(t, cfg)
			rule := func(f alert.Finding) {
				t.Helper()
				if name == "unreadable" {
					if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
						t.Fatal(err)
					}
					return
				}
				path := f.FilePath
				if name == "other file" {
					path += ".other"
				}
				if err := st.SaveSuppressions([]state.SuppressionRule{{Check: f.Check, PathPattern: path}}); err != nil {
					t.Fatal(err)
				}
			}
			run(t, cfg, st, rule, name != "other file", name == "unreadable")
		})
	}
}

func assertPauses(t *testing.T, got []alert.Finding, unreadable bool) {
	t.Helper()
	want := 0
	if unreadable {
		want = 1
	}
	if n := responsePauses(got); n != want {
		t.Errorf("pause notices = %d, want %d: %+v", n, want, got)
	}
}

func TestShellLoaderCleaningHonorsSuppressions(t *testing.T) {
	for _, check := range []string{"shell_startup_backdoor", "suspicious_crontab"} {
		t.Run(check, func(t *testing.T) {
			suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
				home, spool := shellTestDir(t), shellTestDir(t)
				withShellCleanRoots(t, home, spool)
				cfg.AutoResponse.QuarantineFiles = true
				path := filepath.Join(home, "alice", ".bashrc")
				if check == "suspicious_crontab" {
					path = filepath.Join(spool, "alice")
				}
				writeShellTestFile(t, path, testLoaderMarker+"\n", 0o600)
				findings := []alert.Finding{{Check: check, Severity: alert.Critical, FilePath: path}}
				rule(findings[0])

				got := AutoCleanShellLoaders(cfg, findings)

				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(data), testLoaderMarker) != kept {
					t.Errorf("file = %q, want the loader kept: %t", data, kept)
				}
				assertPauses(t, got, unreadable)
				if f := findings[0]; f.AutoFileResponseEvaluated == kept || strings.Contains(f.Context, "cannot read suppression rules") != unreadable {
					t.Errorf("finding = %+v", f)
				}
				attempts := 1
				if kept {
					attempts = 0
				}
				if n := fileResponseAttempts(t, cfg.StatePath); n != attempts {
					t.Errorf("charged attempts = %d, want %d", n, attempts)
				}
				// A refunded attempt leaves the state file behind.
				if exists(filepath.Join(cfg.StatePath, fileResponseStateName)) == kept {
					t.Errorf("an attempt was reserved for a file kept = %t", kept)
				}
			})
		})
	}
}

// An operator can save a rule while the cleaner waits for admission.
func TestShellLoaderSuppressedDuringAdmission(t *testing.T) {
	home := shellTestDir(t)
	withShellCleanRoots(t, home, shellTestDir(t))
	cfg := shellCleanConfig(t)
	st := storeForConfig(t, cfg)
	path := filepath.Join(home, "alice", ".bashrc")
	writeShellTestFile(t, path, testLoaderMarker+"\n", 0o600)
	findings := []alert.Finding{{Check: "shell_startup_backdoor", Severity: alert.Critical, FilePath: path}}
	now := fileResponseNow
	t.Cleanup(func() { fileResponseNow = now })
	fileResponseNow = func() time.Time {
		if err := st.SaveSuppressions([]state.SuppressionRule{{Check: findings[0].Check}}); err != nil {
			t.Fatal(err)
		}
		return now()
	}

	got := AutoCleanShellLoaders(cfg, findings)

	if data, _ := os.ReadFile(path); string(data) != testLoaderMarker+"\n" || len(got) != 0 {
		t.Errorf("file = %q, actions = %+v; want it untouched", data, got)
	}
	if n := fileResponseAttempts(t, cfg.StatePath); n != 0 || findings[0].AutoFileResponseEvaluated {
		t.Errorf("attempts = %d, evaluated = %t; want the reservation released", n, findings[0].AutoFileResponseEvaluated)
	}
}

func TestVirtualPatchHonorsSuppressions(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
			cfg.AutoResponse.VirtualPatchExposedFiles = config.VirtualPatchAuto
			cfg.AutoResponse.DryRun = &dryRun
			dir := filepath.Join(vpTestEnv(t), "dom")
			file := filepath.Join(dir, ".env")
			mustWrite(t, file, "S=1")
			f := vpFinding("web_exposed_config_leak", file)
			rule(f)

			got := AutoVirtualPatchExposedFiles(cfg, []alert.Finding{f})

			if exists(filepath.Join(dir, ".htaccess")) != (!kept && !dryRun) {
				t.Errorf("wrong deny rule state: dry run = %t, kept = %t", dryRun, kept)
			}
			assertPauses(t, got, unreadable)
			if actions := len(got) - responsePauses(got); (actions == 0) != kept {
				t.Errorf("actions = %+v, want none: %t", got, kept)
			}
		})
	}
}

// The scan loads the rules for these two responses itself.
func TestScanWithUnreadableRulesLeavesHostAlone(t *testing.T) {
	const directives = "Options -Indexes\nSecRuleEngine Off\n"
	for _, response := range []string{"kill", "htaccess"} {
		for _, unreadable := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/unreadable=%t", response, unreadable), func(t *testing.T) {
				cfg, homes := restoreFileResponseFixture(t, "")
				st := storeForConfig(t, cfg)
				if unreadable {
					if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				var source []alert.Finding
				var acted func() bool
				if response == "kill" {
					cfg.AutoResponse.KillProcesses = true
					withActionSink(t)
					calls := withSimulatedProcessSignal(t)
					withMockOS(t, &procMock{uid: "1001", exe: "/tmp/other", uptime: 1000, startTick: 1})
					source = []alert.Finding{{Check: "suspicious_process", Severity: alert.Critical, PID: 43, Program: "/tmp/other"}}
					acted = func() bool { return len(calls.signaled) != 0 }
				} else {
					cfg.AutoResponse.CleanHtaccess = true
					t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
					path := responseFile(t, homes, "alice", ".htaccess", []byte(directives)).FilePath
					source, _ = AuditHtaccessFile(path)
					acted = func() bool {
						data, err := os.ReadFile(path)
						if err != nil {
							t.Fatal(err)
						}
						return string(data) != directives
					}
				}
				check := source[0].Check

				got, _ := runParallel(cfg, st, []namedCheck{{"source", func(context.Context, *config.Config, *state.Store) []alert.Finding {
					return source
				}}}, "deep", false)

				if acted() == unreadable {
					t.Errorf("acted = %t with unreadable rules = %t", !unreadable, unreadable)
				}
				assertPauses(t, got, unreadable)
				if !slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Check == check }) {
					t.Errorf("report lost: %+v", got)
				}
			})
		}
	}
}
