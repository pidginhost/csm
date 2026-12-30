//go:build linux

package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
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

func TestSuppressionNoticeSharedForOneHour(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	st := storeForConfig(t, cfg)
	if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := st.SuppressionsForResponse()
	if err == nil {
		t.Fatal("wanted a read error")
	}
	previous := fileResponseNow
	t.Cleanup(func() { fileResponseNow = previous })
	now := time.Now()
	fileResponseNow = func() time.Time { return now }
	yara := alert.Finding{Check: "yara_match_realtime"}
	f := alert.Finding{Check: "webshell"}
	if paused := SuppressionsPause(cfg, err, []alert.Finding{yara}); paused != nil {
		t.Fatalf("YARA raised a pause: %+v", paused)
	}
	paused := SuppressionsPause(cfg, err, []alert.Finding{yara, f})
	if paused == nil || paused.DedupKey != "suppressions" {
		t.Fatalf("mixed batch pause = %+v", paused)
	}
	other := *paused
	other.Check = "other"
	ReleaseSuppressionPause(cfg, other)
	limit := fileResponseNotice(cfg.StatePath, now, "host_limit", "", "Limit reached")
	if limit == nil {
		t.Fatal("missing host limit notice")
	}
	ReleaseSuppressionPause(cfg, *limit)
	if again := fileResponseNotice(cfg.StatePath, now, "host_limit", "", "Limit reached"); again != nil {
		t.Error("dropped suppression warning released another rate limit")
	}
	rules := readResponseRules(st.Directory())
	now = now.Add(time.Hour - time.Nanosecond)
	if skip, notice := rules.suppressed(&f, ""); !skip || notice != nil {
		t.Fatalf("before one hour: skip = %t, notice = %+v", skip, notice)
	}
	now = now.Add(time.Nanosecond)
	if skip, notice := rules.suppressed(&f, ""); !skip || notice == nil || notice.DedupKey != "suppressions" {
		t.Fatalf("after one hour: skip = %t, notice = %+v", skip, notice)
	}
	ReleaseSuppressionPause(cfg, *paused)
	if again := SuppressionsPause(cfg, err, []alert.Finding{f}); again != nil {
		t.Errorf("a late release cleared the next reminder: %+v", again)
	}
}

func TestHourlySuppressionPauseDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &config.Config{StatePath: t.TempDir()}
		cfg.AutoResponse.Enabled = true
		st := storeForConfig(t, cfg)
		for i := range 3 {
			notice := SuppressionsPause(cfg, os.ErrPermission, []alert.Finding{{Check: "webshell"}})
			if notice == nil {
				t.Fatalf("no pause notice at hour %d", i)
			}
			batch := []alert.Finding{*notice}
			if got := st.FilterNew(batch); len(got) != 1 {
				t.Errorf("hour %d: missing from history", i)
			}
			send, finish := st.BeginDelivery(batch)
			finish(send)
			if len(send) != 1 {
				t.Errorf("hour %d: no delivery", i)
			}
			st.Update(batch)
			replay, finish := st.BeginDelivery(batch)
			finish(replay)
			if len(replay) != 0 || len(st.FilterNew(batch)) != 0 {
				t.Fatalf("hour %d: the same notice was offered twice", i)
			}
			time.Sleep(time.Hour)
		}
	})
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

func TestVirtualPatchRechecksRulesBeforeCommit(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.VirtualPatchExposedFiles = config.VirtualPatchAuto
		dir := filepath.Join(vpTestEnv(t), "site")
		file := filepath.Join(dir, "info.php")
		mustWrite(t, file, "sample")
		batch := []alert.Finding{vpFinding("web_exposed_phpinfo", file)}
		changed := false
		virtualPatchBeforeCommitForTest = func(string, string) {
			rule(batch[0])
			changed = true
		}

		got := AutoVirtualPatchExposedFiles(cfg, batch)

		if !changed || exists(filepath.Join(dir, ".htaccess")) == kept {
			t.Fatalf("rule changed = %t, want site untouched = %t, actions = %+v", changed, kept, got)
		}
		assertPauses(t, got, unreadable)
		if !kept {
			if len(got) != 1 || got[0].Check != "auto_response" {
				t.Errorf("missing virtual patch action: %+v", got)
			}
			return
		}
		if len(got) != responsePauses(got) || strings.Contains(batch[0].Context, unreadableSuppressionsNote) != unreadable {
			t.Errorf("unexpected response: %+v, finding: %+v", got, batch[0])
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(file) {
			t.Errorf("site contents = %v, %v", entries, err)
		}
		if entries, err := os.ReadDir(htaccessBackupDirRoot); err != nil || len(entries) != 0 {
			t.Errorf("leftover backup: %v, %v", entries, err)
		}
		if result := VirtualPatchExposedFile(file); !result.Success {
			t.Errorf("manual patch failed: %+v", result)
		}
	})
}

func TestVirtualPatchCancellationLeavesIndependentCheckEligible(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.VirtualPatchExposedFiles = config.VirtualPatchAuto
	dryRun := false
	cfg.AutoResponse.DryRun = &dryRun
	st := storeForConfig(t, cfg)
	dir := filepath.Join(vpTestEnv(t), "site")
	file := filepath.Join(dir, "info.php")
	mustWrite(t, file, "sample")
	batch := []alert.Finding{
		vpFinding("web_exposed_phpinfo", file),
		vpFinding("web_exposed_config_leak", file),
	}
	commits := 0
	virtualPatchBeforeCommitForTest = func(string, string) {
		commits++
		if commits == 1 {
			if err := st.SaveSuppressions([]state.SuppressionRule{{Check: batch[0].Check, PathPattern: file}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := AutoVirtualPatchExposedFiles(cfg, batch)
	if commits != 2 || len(got) != 1 || got[0].Check != "auto_response" || !exists(filepath.Join(dir, ".htaccess")) {
		t.Errorf("commit attempts = %d, actions = %+v", commits, got)
	}
}

func TestVirtualPatchPauseIsNotAnAction(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.VirtualPatchExposedFiles = config.VirtualPatchAuto
	st := storeForConfig(t, cfg)
	if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := scrapeCounterByAction(t)["virtual_patch_exposed"]
	got, _ := runParallel(cfg, st, []namedCheck{{"source", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return []alert.Finding{vpFinding("web_exposed_phpinfo", "/home/alice/info.php")}
	}}}, "deep", false)
	assertPauses(t, got, true)
	if n := scrapeCounterByAction(t)["virtual_patch_exposed"] - before; n != 0 {
		t.Errorf("counted %.0f patch actions for a pause", n)
	}
}

func TestHtaccessRulesChangeDuringAdmission(t *testing.T) {
	for _, restored := range []bool{false, true} {
		t.Run(fmt.Sprintf("restored=%t", restored), func(t *testing.T) {
			testHtaccessSuppression(t, restored, false)
		})
	}
}

func TestHtaccessAutomaticCleanupReadsRulesWithoutCallerFilter(t *testing.T) {
	testHtaccessSuppression(t, false, true)
}

func testHtaccessSuppression(t *testing.T, restored, before bool) {
	t.Helper()
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.CleanHtaccess = true
		cfg.AutoResponse.QuarantineFiles = true
		t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
		homes := t.TempDir()
		withAccountHomeRoots(t, homes)
		content := []byte("Options -Indexes\nSecRuleEngine Off\n")
		path := responseFile(t, homes, "alice", ".htaccess", content).FilePath
		batch, _ := AuditHtaccessFile(path)
		if len(batch) != 1 {
			t.Fatalf("findings = %+v", batch)
		}
		if restored {
			rememberRemovedFile(path, hashBytes(content), int64(len(content)), "clean")
			batch = []alert.Finding{restoredFinding(path)}
		}
		var got []alert.Finding
		if before {
			rule(batch[0])
			got = AutoCleanHtaccess(cfg, batch)
		} else {
			changed := false
			quarantineSteps[1].at(t, sync.OnceFunc(func() {
				rule(batch[0])
				changed = true
			}))
			if restored {
				got = AutoQuarantineFiles(cfg, batch)
			} else {
				got = AutoCleanHtaccessWithPolicy(cfg, batch, func(alert.Finding) bool { return true })
			}
			if !changed {
				t.Fatal("did not reach admission")
			}
		}
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
			assertResponseFile(t, path, content)
		} else {
			assertResponseFile(t, path, []byte("Options -Indexes\n"))
		}
		if n := fileResponseAttempts(t, cfg.StatePath); n != want || len(got)-responsePauses(got) != want || batch[0].AutoFileResponseEvaluated == kept {
			t.Errorf("attempts = %d, actions = %+v, evaluated = %t, want %d cleanups", n, got, batch[0].AutoFileResponseEvaluated, want)
		}
	})
}

func TestSuppressionPauseSurvivesFailedRefund(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "kept.php", []byte("test"))
	batch := []alert.Finding{f}
	write := writeFileResponseState
	t.Cleanup(func() { writeFileResponseState = write })
	writes := 0
	writeFileResponseState = func(path string, mode os.FileMode, v any) error {
		writes++
		if writes > 1 {
			return os.ErrPermission
		}
		if err := os.WriteFile(filepath.Join(cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		return write(path, mode, v)
	}
	got := AutoQuarantineFiles(cfg, batch)
	if len(got) != 1 || got[0].Check != "auto_response_paused" || got[0].DedupKey != "suppressions" ||
		!strings.Contains(got[0].Details, "suppression rules") || !strings.Contains(got[0].Details, "remains charged") {
		t.Errorf("want one notice explaining the pause and the failed refund, got %+v", got)
	}
	if writes != 2 || batch[0].AutoFileResponseEvaluated || fileResponseAttempts(t, cfg.StatePath) != 1 {
		t.Errorf("writes = %d, evaluated = %t", writes, batch[0].AutoFileResponseEvaluated)
	}
	assertResponseFile(t, f.FilePath, []byte("test"))
}

func TestWPCronMigrationHonorsSuppressions(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		spool := t.TempDir()
		withWPCronSpoolDirs(t, spool)
		const legacy = "# CSM WP-Cron /home/alice/public_html\n" +
			"*/5 * * * * cd '/home/alice/public_html' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
		if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := &migrateCrontabMock{crontabs: map[string]string{"alice": legacy}, installs: map[string]string{}}
		withMockCmd(t, rec.mock())
		cfg.AutoResponse.FixWPCron = true
		cfg.Performance.WPCronFix = wpCronMigrateConfig().Performance.WPCronFix
		rule(alert.Finding{Check: "perf_wp_cron", FilePath: "/home/alice/public_html/wp-config.php"})

		want := 1
		if kept {
			want = 0
		}
		n, paused := MigrateWPCronCrontabs(cfg)
		if (paused != nil) != unreadable || paused != nil && (paused.Check != "auto_response_paused" || paused.DedupKey != "suppressions") {
			t.Errorf("pause = %+v, unreadable = %t", paused, unreadable)
		}
		if n != want || len(rec.installs) != want || (rec.crontabs["alice"] == legacy) != kept {
			t.Errorf("upgraded = %d, installs = %d, want %d", n, len(rec.installs), want)
		}
	})
}

func TestWPCronSuppressionWhileReadingCrontab(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		path, root := wpCronTestEnv(t, sampleWPConfig)
		cfg.AccountRoots = []string{root}
		cfg.AutoResponse.FixWPCron = true
		cfg.Performance.WPCronFix = wpCronMigrateConfig().Performance.WPCronFix
		rec := &crontabRecorder{}
		cmd := rec.mock()
		read := cmd.runContextStdout
		changed := false
		cmd.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "crontab" && containsArg(args, "-l") {
				rule(alert.Finding{Check: "perf_wp_cron", FilePath: path})
				changed = true
			}
			return read(ctx, name, args...)
		}
		withMockCmd(t, cmd)
		got, fixed := AutoFixWPCron(cfg, []alert.Finding{wpCronFinding(path)})
		if !changed {
			t.Fatal("did not read the crontab")
		}
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		content, err := os.ReadFile(path)
		if err != nil || wpCronHasActiveDisableDefine(content) == kept || rec.installCalls != want || len(fixed) != want || len(got)-responsePauses(got) != want {
			t.Errorf("kept = %t, read error = %v, installs = %d, fixed = %v, actions = %+v", kept, err, rec.installCalls, fixed, got)
		}
	})
}

func TestManagedModSecScanHonorsSuppressions(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		withReconcileStore(t)
		f := &fakeManagedModSec{status: "ok", digest: "active"}
		withManagedModSec(t, f)
		platform.ResetForTest()
		t.Cleanup(platform.ResetForTest)
		platform.SetOverrides(platform.Overrides{WebServer: ptrWebServer(platform.WSNginx)})
		ctx := WithModSecReload(t.Context(), &ModSecReloadReconciler{})
		rule(alert.Finding{Check: "waf_status"})
		got := CheckWAFStatus(ctx, cfg, st)
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		if f.installs != want || f.reloads != 0 {
			t.Fatalf("installs = %d, want %d, reloads = %d", f.installs, want, f.reloads)
		}
	})
}

func TestAFAlgRepairHonorsSuppressionAndPreview(t *testing.T) {
	for _, when := range []string{"before scan", "preview", "during inspection", "after marker"} {
		t.Run(when, func(t *testing.T) {
			suppressionCases(t, func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), kept, unreadable bool) {
				// The marker opts in independently of the general response switch.
				cfg.AutoResponse.Enabled = false
				preview := when == "preview"
				save := sync.OnceFunc(func() {
					rule(alert.Finding{Check: "af_alg_enforcement_corrected", FilePath: afAlgMarkerPath})
				})
				if preview || when == "before scan" {
					save()
				}
				modules := filepath.Join(t.TempDir(), "modules")
				mustWrite(t, modules, "af_alg 16384 0 - Live 0x0\n")
				writes, unloads := 0, 0
				withMockOS(t, &mockOS{
					stat: func(name string) (os.FileInfo, error) {
						if name == afAlgMarkerPath {
							return fakeFileInfo{name: name, size: 1}, nil
						}
						return nil, os.ErrNotExist
					},
					readFile: func(string) ([]byte, error) {
						if when == "during inspection" {
							save()
						}
						return []byte("changed"), nil
					},
					open: func(name string) (*os.File, error) {
						if name == "/proc/modules" {
							return os.Open(modules)
						}
						return nil, os.ErrNotExist
					},
					writeFile: func(string, []byte, os.FileMode) error {
						writes++
						if when == "after marker" {
							save()
						}
						return nil
					},
				})
				withMockCmd(t, &mockCmd{run: func(name string, _ ...string) ([]byte, error) {
					if name == "modprobe" {
						unloads++
					}
					return nil, nil
				}})
				ctx := context.WithValue(t.Context(), scanDryRunKey{}, preview)
				got := CheckAFAlgEnforcement(ctx, cfg, st)
				want := 1
				if kept || preview {
					want = 0
				}
				wantWrites := want
				if when == "after marker" {
					wantWrites = 1
				}
				if writes != wantWrites || unloads != want {
					t.Errorf("marker writes = %d, unloads = %d, want %d/%d", writes, unloads, wantWrites, want)
				}
				assertPauses(t, got, unreadable && !preview)
				if len(got) != 1+responsePauses(got) || got[0].Check != "af_alg_enforcement_corrected" || got[0].FilePath != afAlgMarkerPath || strings.Contains(got[0].Message, "re-applied") != (want == 1) {
					t.Errorf("drift report = %+v", got)
				}
				if kept && !preview {
					if res, err := EnforceAFAlgBlocked(); err != nil || !res.MarkerWritten || writes != wantWrites+1 || unloads != 1 {
						t.Errorf("manual hardening = %+v, %v", res, err)
					}
				}
			})
		})
	}
}

func TestShieldSuppressionDuringAdmission(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		shield, ini, list, f := shieldResponseFixture(t, "")
		shield.StatePath = cfg.StatePath
		before, err := os.ReadFile(ini)
		if err != nil {
			t.Fatal(err)
		}
		changed := false
		quarantineSteps[1].at(t, sync.OnceFunc(func() {
			rule(f)
			changed = true
		}))
		batch := []alert.Finding{f}
		got, fixed := AutoNeutralizeShieldOverrides(shield, batch)
		if !changed {
			t.Fatal("did not reach admission")
		}
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
			assertResponseFile(t, ini, before)
		}
		if exists(list) == kept || ShieldOverridesRecorded(cfg.StatePath) == kept || len(fixed) != want || len(got)-responsePauses(got) != want || batch[0].AutoFileResponseEvaluated == kept {
			t.Errorf("kept = %t, prelude list = %t, recorded = %t, fixed = %v, actions = %+v, evaluated = %t", kept, exists(list), ShieldOverridesRecorded(cfg.StatePath), fixed, got, batch[0].AutoFileResponseEvaluated)
		}
		budget, err := readFileResponseState(filepath.Join(cfg.StatePath, shieldResponseBucket.state), fileResponseNow())
		if err != nil || len(budget.Attempts) != want {
			t.Errorf("budget = %+v, %v, want %d attempts", budget, err, want)
		}
	})
}

func TestScanUsesOpenStoreForFileResponses(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		path := filepath.Join(vpTestEnv(t), "site", "info.php")
		mustWrite(t, path, "sample")
		f := vpFinding("web_exposed_phpinfo", path)
		rule(f)
		cfg.AutoResponse.VirtualPatchExposedFiles = config.VirtualPatchAuto
		reloaded := t.TempDir()
		cfg.StatePath = reloaded
		got, _ := runParallel(cfg, st, []namedCheck{{"source", func(context.Context, *config.Config, *state.Store) []alert.Finding {
			return []alert.Finding{f}
		}}}, "deep", false)
		assertPauses(t, got, unreadable)
		if exists(filepath.Join(filepath.Dir(path), ".htaccess")) == kept || cfg.StatePath != reloaded {
			t.Errorf("wanted site untouched = %t and config unchanged, got actions %+v, state path %q", kept, got, cfg.StatePath)
		}
	})
}

func TestScanUsesConfiguredBudgetWithOpenStoreRules(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		home := shellTestDir(t)
		withShellCleanRoots(t, home, shellTestDir(t))
		cfg.AutoResponse.QuarantineFiles = true
		path := filepath.Join(home, "alice", ".bashrc")
		writeShellTestFile(t, path, testLoaderMarker+"\n", 0o600)
		f := alert.Finding{Check: "shell_startup_backdoor", Severity: alert.Critical, FilePath: path}
		rule(f)
		cfg.StatePath = t.TempDir()
		got, _ := runParallel(cfg, st, []namedCheck{{"source", func(context.Context, *config.Config, *state.Store) []alert.Finding {
			return []alert.Finding{f}
		}}}, "deep", false)
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		if n := fileResponseAttempts(t, cfg.StatePath); n != want || fileResponseAttempts(t, st.Directory()) != 0 {
			t.Errorf("charged %d attempts in the configured budget, want %d there and none in the store", n, want)
		}
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), testLoaderMarker) != kept {
			t.Errorf("kept = %t, file = %q, err = %v", kept, data, err)
		}
	})
}

func permissionFixFinding(t *testing.T, cfg *config.Config) alert.Finding {
	t.Helper()
	cfg.AutoResponse.EnforcePermissions = true
	dir := t.TempDir()
	withFixPermissionsAllowedRoots(t, dir)
	path := filepath.Join(dir, "index.php")
	mustWrite(t, path, "test")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	return alert.Finding{Check: "world_writable_php", FilePath: path, Severity: alert.High}
}

func TestPermissionFixRechecksSuppression(t *testing.T) {
	testPermissionFixSuppression(t, false)
}

func TestPermissionFixRulesDuringPathResolution(t *testing.T) {
	testPermissionFixSuppression(t, true)
}

func testPermissionFixSuppression(t *testing.T, duringResolution bool) {
	t.Helper()
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		f := permissionFixFinding(t, cfg)
		changed := false
		save := func() { rule(f); changed = true }
		if duringResolution {
			withFixAfterPathResolved(t, func(string) { save() })
		} else {
			save()
		}
		got, fixed := AutoFixPermissions(cfg, []alert.Finding{f})
		if !changed {
			t.Fatal("path was never resolved")
		}
		assertPauses(t, got, unreadable)
		want, mode := 1, os.FileMode(0o644)
		if kept {
			want, mode = 0, 0o666
		}
		info, err := os.Stat(f.FilePath)
		if err != nil || info.Mode().Perm() != mode || len(fixed) != want || len(got)-responsePauses(got) != want {
			t.Errorf("file = %v, %v, actions = %+v, fixed = %v, want mode %o and %d changes", info, err, got, fixed, mode, want)
		}
	})
}

func TestPermissionFixWhenRuleDirectoryDisappears(t *testing.T) {
	cfg := &config.Config{StatePath: filepath.Join(t.TempDir(), "state")}
	cfg.AutoResponse.Enabled = true
	st := storeForConfig(t, cfg)
	f := permissionFixFinding(t, cfg)
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: f.Check}}); err != nil {
		t.Fatal(err)
	}
	away := cfg.StatePath + ".away"
	if err := os.Rename(cfg.StatePath, away); err != nil {
		t.Fatal(err)
	}
	got, fixed := AutoFixPermissions(cfg, []alert.Finding{f})
	assertPauses(t, got, true)
	info, err := os.Stat(f.FilePath)
	if err != nil || info.Mode().Perm() != 0o666 || len(fixed) != 0 || len(got) != 1 {
		t.Errorf("lost state directory: file = %v, %v, actions = %+v, fixed = %v", info, err, got, fixed)
	}
	if err := os.Rename(away, cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got, fixed := AutoFixPermissions(cfg, []alert.Finding{f}); len(got) != 0 || len(fixed) != 0 {
		t.Fatalf("restored suppression ignored: actions = %+v, fixed = %v", got, fixed)
	}
}

func TestPreloadRetryReportsUnreadableRules(t *testing.T) {
	testPreloadRetry(t, func(path string) error { return os.WriteFile(path, []byte("{"), 0o600) })
}

func TestPreloadRetryWithBrokenRuleLink(t *testing.T) {
	testPreloadRetry(t, func(path string) error { return os.Symlink("missing", path) })
}

func testPreloadRetry(t *testing.T, breakRules func(string) error) {
	t.Helper()
	h, st := newPreloadHost(t), newTestStore(t)
	cfg := preloadCfg()
	RecordPreloadEntries(st)
	if err := breakRules(filepath.Join(st.Directory(), "suppressions.json")); err != nil {
		t.Fatal(err)
	}
	if due, paused := preloadRemovalDue(t.Context(), debianHost, cfg, st); due || paused != nil {
		t.Fatalf("no new entries: due = %t, notice = %+v", due, paused)
	}
	added := h.library(t, "later.so")
	putFile(t, h.file, added+"\n")
	if due, paused := preloadRemovalDue(t.Context(), debianHost, cfg, st); due || paused == nil || paused.Check != "auto_response_paused" || paused.DedupKey != "suppressions" {
		t.Fatalf("unreadable: due = %t, notice = %+v", due, paused)
	}
	if due, paused := preloadRemovalDue(t.Context(), debianHost, cfg, st); due || paused != nil {
		t.Fatalf("repeated check: due = %t, notice = %+v", due, paused)
	}
	if err := st.SaveSuppressions([]state.SuppressionRule{}); err != nil {
		t.Fatal(err)
	}
	if due, paused := preloadRemovalDue(t.Context(), debianHost, cfg, st); !due || paused != nil {
		t.Fatalf("repaired: due = %t, notice = %+v", due, paused)
	}
}

func TestPreloadRulesDuringPackageCheck(t *testing.T) {
	for _, when := range []string{"before worker", "first query", "backup", "journal", "confirmation", "confirmation reply"} {
		t.Run(when, func(t *testing.T) {
			suppressionCases(t, func(t *testing.T, cfg *config.Config, st *state.Store, rule func(alert.Finding), kept, unreadable bool) {
				cfg.AutoResponse.QuarantineFiles = true
				h := newPreloadHost(t)
				captureActions(t)
				calls := stubPreloadWorkerOn(t, debianHost)
				run := runPreloadWorker
				runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
					req.RulesDir = cfg.StatePath
					result, err := run(ctx, cfg, req)
					if req.Finish && when == "confirmation reply" {
						if saveErr := st.SaveSuppressions([]state.SuppressionRule{}); saveErr != nil {
							t.Fatal(saveErr)
						}
					}
					return result, err
				}
				known := h.library(t, "known.so") + "\n"
				putFile(t, h.file, known)
				RecordPreloadEntries(st)
				added := h.library(t, "new.so")
				body := known + added + "\n"
				putFile(t, h.file, body)
				f := preloadFinding(h.file)
				changed := false
				save := func() { rule(f); changed = true }
				switch when {
				case "before worker":
					save()
				case "backup", "journal":
					syncUndo := hardeningUndoSync
					t.Cleanup(func() { hardeningUndoSync = syncUndo })
					hardeningUndoSync = func(file *os.File) error {
						if when == "journal" && !preloadCheckOpen() {
							return syncUndo(file)
						}
						hardeningUndoSync = syncUndo
						save()
						return syncUndo(file)
					}
				default:
					h.onQuery = func() {
						if !changed && (h.content(t) == known) == strings.HasPrefix(when, "confirmation") {
							save()
						}
					}
				}
				before, err := os.Stat(h.file)
				if err != nil {
					t.Fatal(err)
				}
				got := RespondToPreload(t.Context(), cfg, st, f)
				assertPauses(t, got, unreadable)
				want, workers := known, 2
				if kept {
					want = body
					switch when {
					case "before worker":
						workers = 0
					case "first query", "backup", "journal":
						workers = 1
					}
					if workers < 2 {
						if after, err := os.Stat(h.file); err != nil || !os.SameFile(before, after) {
							t.Errorf("the worker replaced the list while changes were paused: %v", err)
						}
					}
					if len(got) != responsePauses(got) {
						t.Errorf("unexpected findings after policy refusal: %+v", got)
					}
				}
				removed := slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Check == "auto_response" })
				if !changed || *calls != workers || h.content(t) != want || preloadCheckOpen() || removed == kept {
					t.Errorf("saved = %t, workers = %d, list = %q, open = %t, actions = %+v", changed, *calls, h.content(t), preloadCheckOpen(), got)
				}
				if err := st.SaveSuppressions([]state.SuppressionRule{}); err != nil {
					t.Fatal(err)
				}
				_, _, fresh := unknownPreloadEntries(st)
				var pending []string
				if unreadable {
					pending = []string{added}
				}
				if !slices.Equal(fresh, pending) {
					t.Errorf("new entries after clearing rules = %q, should retry only for unreadable rules", fresh)
				}
				if due, paused := preloadRemovalDue(t.Context(), debianHost, cfg, st); due != unreadable || paused != nil {
					t.Errorf("after repair: due = %t, notice = %+v, want retry = %t", due, paused, unreadable)
				}
				if unreadable {
					retry := RespondToPreload(t.Context(), cfg, st, f)
					if *calls != workers+2 || h.content(t) != known || preloadCheckOpen() || len(retry) != 1 || retry[0].Check != "auto_response" {
						t.Errorf("retry after repair: workers = %d, list = %q, open = %t, actions = %+v", *calls, h.content(t), preloadCheckOpen(), retry)
					}
				}
			})
		})
	}
}

// A change of state_path needs a restart. A worker can already see that
// edit when the running daemon still saves suppressions in the old store.
func TestPreloadWorkerWithPendingStatePath(t *testing.T) {
	for _, step := range []string{"hold", "confirmation"} {
		t.Run(step, func(t *testing.T) {
			h, st := newPreloadHost(t), newTestStore(t)
			cfg := preloadCfg()
			cfg.StatePath = st.Directory()
			next := t.TempDir()
			captureActions(t)
			known := h.library(t, "known.so") + "\n"
			putFile(t, h.file, known)
			RecordPreloadEntries(st)
			body := known + h.library(t, "added.so") + "\n"
			putFile(t, h.file, body)

			prev := runPreloadWorker
			t.Cleanup(func() { runPreloadWorker = prev })
			calls := 0
			runPreloadWorker = func(ctx context.Context, cfg *config.Config, req PreloadRequest) (PreloadResult, error) {
				look := func(string) (string, error) { return "/usr/bin/systemd-run", nil }
				run := func(_ context.Context, input []byte, _ string, args ...string) ([]byte, error) {
					if slices.Contains(args, "/bin/true") {
						return nil, nil
					}
					var out bytes.Buffer
					err := HandlePreload(bytes.NewReader(input), &out, func(r PreloadRequest) (PreloadResult, error) {
						calls++
						r.RulesDir = st.Directory()
						if r.Finish == (step == "confirmation") {
							r.RulesDir = next
							if err := os.WriteFile(filepath.Join(st.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
								t.Fatal(err)
							}
						}
						if r.Finish {
							return r.FinishEntries(ctx, debianHost, nil), nil
						}
						return RemoveNewPreloadEntries(ctx, debianHost, r, false), nil
					})
					return out.Bytes(), err
				}
				return launchPreloadWorker(ctx, "/usr/sbin/csm", cfg, look, run, req)
			}
			got := RespondToPreload(t.Context(), cfg, st, preloadFinding(h.file))
			assertPauses(t, got, true)
			want := 1
			if step == "confirmation" {
				want = 2
			}
			if calls != want || len(got) != 1 || h.content(t) != body || preloadCheckOpen() {
				t.Fatalf("workers = %d, list = %q, open = %t, notices = %+v", calls, h.content(t), preloadCheckOpen(), got)
			}
			if err := st.SaveSuppressions([]state.SuppressionRule{}); err != nil {
				t.Fatal(err)
			}
			if due, paused := preloadRemovalDue(t.Context(), debianHost, cfg, st); !due || paused != nil {
				t.Errorf("after repair: due = %t, notice = %+v", due, paused)
			}
		})
	}
}

func TestPrivilegeBitsWorkerWithPendingStatePath(t *testing.T) {
	cfg := liveCfg()
	cfg.StatePath = t.TempDir()
	st := storeForConfig(t, cfg)
	worker := *cfg
	worker.StatePath = t.TempDir()
	const mode = 0o755 | os.ModeSetuid
	path := packagedProgram(t, mode)
	packageOwning(t, "100755", path)
	sink := captureActions(t)
	stubPrivilegeBitsWorker(t, func(files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		look := func(string) (string, error) { return "/usr/bin/systemd-run", nil }
		run := func(ctx context.Context, input []byte, _ string, args ...string) ([]byte, error) {
			if slices.Contains(args, "/bin/true") {
				return nil, nil
			}
			if err := st.SaveSuppressions([]state.SuppressionRule{{Check: "rpm_integrity", PathPattern: path}}); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err := HandlePrivilegeBits(bytes.NewReader(input), &out, func(batch []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
				return RemoveAddedPrivilegeBits(ctx, almaHost, batch, &worker), nil
			})
			return out.Bytes(), err
		}
		return launchPrivilegeBitsWorker(t.Context(), "/usr/sbin/csm", cfg, look, run, files)
	})
	got, fixed := AutoRemovePrivilegeBits(t.Context(), cfg, []alert.Finding{privilegeFinding(path)})
	assertPauses(t, got, true)
	if fileMode(t, path) != mode || len(fixed) != 0 || len(got) != 1 || len(sink.records) != 1 || sink.records[0].Result != "refused" {
		t.Fatalf("mode = %v, fixed = %v, actions = %+v, records = %+v", fileMode(t, path), fixed, got, sink.records)
	}
}

func TestPrivilegeBitsRecheckRulesBeforeChmod(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.EnforcePermissions = true
		const mode = 0o755 | os.ModeSetuid
		path := packagedProgram(t, mode)
		packageOwning(t, "100755", path)
		f := privilegeFinding(path)
		f.FilePath = path
		old := beforePrivilegeBitsChange
		t.Cleanup(func() { beforePrivilegeBitsChange = old })
		beforePrivilegeBitsChange = func() { rule(f) }
		sink := captureActions(t)
		stubPrivilegeBitsWorker(t, func(files []PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
			return RemoveAddedPrivilegeBits(t.Context(), almaHost, files, cfg), nil
		})
		got, fixed := AutoRemovePrivilegeBits(t.Context(), cfg, []alert.Finding{f})
		assertPauses(t, got, unreadable)
		if len(sink.records) != 1 {
			t.Fatalf("action log = %+v", sink.records)
		}
		if kept {
			if fileMode(t, path) != mode || len(fixed) != 0 || len(got) != responsePauses(got) || sink.records[0].Result != "refused" {
				t.Fatalf("mode = %v, fixed = %v, actions = %+v, records = %+v", fileMode(t, path), fixed, got, sink.records)
			}
		} else if fileMode(t, path) != 0o755 || !slices.Equal(fixed, []string{f.Key()}) || len(got) != 1 || got[0].Check != "auto_response" || sink.records[0].Result != "applied" {
			t.Fatalf("mode = %v, fixed = %v, actions = %+v, records = %+v", fileMode(t, path), fixed, got, sink.records)
		}
	})
}

func TestProcessResponseRechecksSuppression(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.KillProcesses = true
		withActionSink(t)
		calls := withSimulatedProcessSignal(t)
		withMockOS(t, &procMock{uid: "1001", exe: "/tmp/other", uptime: 1000, startTick: 1})
		f := alert.Finding{Check: "suspicious_process", Severity: alert.Critical, PID: 43, Program: "/tmp/other", Timestamp: time.Now()}
		rule(alert.Finding{Check: f.Check, FilePath: f.Program})
		batch := []alert.Finding{f}
		got := AutoKillProcesses(t.Context(), cfg, batch)
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		if len(calls.signaled) != want || len(got)-responsePauses(got) != want || !batch[0].AutoProcessResponseEvaluated {
			t.Errorf("signals = %v, actions = %+v, evaluated = %t, want %d terminations", calls.signaled, got, batch[0].AutoProcessResponseEvaluated, want)
		}
	})
}

func TestProcessResponseRechecksRulesWithProcessHandle(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.KillProcesses = true
		withActionSink(t)
		calls := withSimulatedProcessSignal(t)
		withMockOS(t, &procMock{uid: "1001", exe: "/tmp/other", uptime: 1000, startTick: 1})
		f := alert.Finding{Check: "suspicious_process", Severity: alert.Critical, PID: 43, Program: "/tmp/other", Timestamp: time.Now()}
		simulated := signalProcess
		signalProcess = func(ctx context.Context, pid int, sig syscall.Signal, verify func() error) error {
			rule(alert.Finding{Check: f.Check, FilePath: f.Program})
			return simulated(ctx, pid, sig, verify)
		}
		got := AutoKillProcesses(t.Context(), cfg, []alert.Finding{f})
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		if !slices.Equal(calls.requested, []int{f.PID}) || len(calls.signaled) != want || len(got)-responsePauses(got) != want {
			t.Errorf("requested = %v, signaled = %v, actions = %+v", calls.requested, calls.signaled, got)
		}
	})
}

func TestDBResponseRechecksRulesAfterSessionQuery(t *testing.T) {
	for _, check := range []string{"db_options_injection", "db_siteurl_hijack"} {
		t.Run(check, func(t *testing.T) {
			suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
				cfg.AutoResponse.CleanDatabase = true
				withDatabaseCoverageInstalls(t, map[string]string{
					"/home/alice/public_html/wp-config.php": databaseCoverageConfig("site"),
				}, nil)
				f := alert.Finding{Check: check, Severity: alert.High, Message: "database compromise", Details: "Database: site\nOption: injected_option\nsiteurl = " + sharedDatabaseScript}
				writes, queries := 0, 0
				const session = `a:1:{s:2:"ip";s:10:"192.0.2.10";}`
				mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
					switch {
					case strings.Contains(query, "SELECT option_value"):
						return []string{sharedDatabaseScript}, nil
					case strings.Contains(query, "SELECT meta_value FROM wp_usermeta"):
						return []string{session}, nil
					case strings.Contains(query, "SELECT user_id, meta_value"):
						queries++
						rule(f)
						return []string{"1\t" + session}, nil
					case !strings.HasPrefix(query, "SELECT "):
						writes++
					}
					return nil, nil
				})
				t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
				withOptionExec(t, func(string, []any) (int64, error) {
					writes++
					return 1, nil
				})
				got := AutoRespondDBMalwareWithPolicy(cfg, []alert.Finding{f}, func(alert.Finding) bool { return true })
				assertPauses(t, got, unreadable)
				wantWrites := 0
				if !kept {
					wantWrites = 1
					if check == "db_options_injection" {
						wantWrites += 2
					}
				}
				if queries != 1 || writes != wantWrites || len(got) == 0 || !strings.Contains(got[0].Details, "192.0.2.10") || kept && len(got) != 1+responsePauses(got) {
					t.Errorf("queries = %d, writes = %d, actions = %+v", queries, writes, got)
				}
			})
		})
	}
}

func TestDBResponseRechecksRulesAfterOptionBackup(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.CleanDatabase = true
		withDatabaseCoverageInstalls(t, map[string]string{
			"/home/alice/public_html/wp-config.php": databaseCoverageConfig("site"),
		}, nil)
		f := alert.Finding{Check: "db_options_injection", Severity: alert.High, Details: "Database: site\nOption: injected_option"}
		mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
			if strings.Contains(query, "SELECT option_value") {
				return []string{sharedDatabaseScript}, nil
			}
			return nil, nil
		})
		t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
		backups, updates := 0, 0
		withOptionExec(t, func(stmt string, _ []any) (int64, error) {
			if strings.HasPrefix(stmt, "INSERT ") {
				backups++
				rule(f)
			} else {
				updates++
			}
			return 1, nil
		})
		got := AutoRespondDBMalware(cfg, []alert.Finding{f})
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		if backups != 1 || updates != want || len(got) != want+responsePauses(got) {
			t.Errorf("backups = %d, updates = %d, actions = %+v", backups, updates, got)
		}
	})
}

func TestDBResponseRechecksRulesAfterReadingObject(t *testing.T) {
	suppressionCases(t, func(t *testing.T, cfg *config.Config, _ *state.Store, rule func(alert.Finding), kept, unreadable bool) {
		cfg.AutoResponse.CleanDatabase = true
		db := withDBObjectsTempStore(t)
		withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
		f := maliciousObjectFinding()
		reads, drops := 0, 0
		withMockCmd(t, &mockCmd{run: func(_ string, args ...string) ([]byte, error) {
			stmt := strings.Join(args, " ")
			switch {
			case strings.Contains(stmt, "SHOW CREATE"):
				reads++
				rule(f)
				return []byte("evil_obj\tSTRICT_TRANS_TABLES\tCREATE TRIGGER `evil_obj` BEFORE INSERT ON x FOR EACH ROW BEGIN END\tutf8mb4\tutf8mb4_0900_ai_ci\tutf8mb4_0900_ai_ci\n"), nil
			case strings.Contains(stmt, "DROP"):
				drops++
			}
			return nil, nil
		}})
		got := AutoRespondDBMalware(cfg, []alert.Finding{f})
		assertPauses(t, got, unreadable)
		want := 1
		if kept {
			want = 0
		}
		backups, err := db.ListDBObjectBackups("alice")
		if err != nil || len(backups) != want || reads != 1 || drops != want || len(got) != want+responsePauses(got) {
			t.Errorf("reads = %d, backups = %d (%v), drops = %d, actions = %+v", reads, len(backups), err, drops, got)
		}
	})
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
