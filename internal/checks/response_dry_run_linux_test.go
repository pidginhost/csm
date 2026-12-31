//go:build linux

package checks

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

const (
	quarantineOp = "respond.quarantine_file"
	cleanOp      = "respond.clean_file"
)

// heldSettings are the two ways a host is in dry run.
var heldSettings = map[string]*bool{"omitted": nil, "true": new(true)}

// dryRunSink collects action records and forgets earlier previews.
func dryRunSink(t *testing.T) *recordingSink {
	t.Helper()
	previews := responsePreviews
	responsePreviews = newResponsePreviewMemory(time.Now)
	t.Cleanup(func() { responsePreviews = previews })
	return withActionSink(t)
}

func goLive(cfg *config.Config) { cfg.AutoResponse.DryRun = new(false) }

// fileDryRun is one file a responder would change.
type fileDryRun struct {
	cfg     *config.Config
	path    string
	op      string
	finding alert.Finding
	respond func([]alert.Finding) (actions []alert.Finding, fixedKeys []string)
}

func batchQuarantine(cfg *config.Config) func([]alert.Finding) ([]alert.Finding, []string) {
	return func(fs []alert.Finding) ([]alert.Finding, []string) { return AutoQuarantineFiles(cfg, fs), nil }
}

func inlineAction(qPath string, moved bool, paused *alert.Finding) ([]alert.Finding, []string) {
	var actions []alert.Finding
	if moved || qPath != "" {
		actions = append(actions, alert.Finding{Check: "auto_response", RemediationStatus: "quarantined"})
	}
	if paused != nil {
		actions = append(actions, *paused)
	}
	return actions, nil
}

func fileDryRunCases() map[string]func(*testing.T) fileDryRun {
	const infected = "<?php\n@include('/tmp/payload.php');\necho 'site';\n"
	batch := func(name, body, check, op string) func(*testing.T) fileDryRun {
		return func(t *testing.T) fileDryRun {
			cfg, homes := fileResponseFixture(t, "")
			f := responseFile(t, homes, "alice", name, []byte(body))
			f.Check = check
			return fileDryRun{cfg, f.FilePath, op, f, batchQuarantine(cfg)}
		}
	}
	return map[string]func(*testing.T) fileDryRun{
		"batch quarantine": batch("source.bin", "test evidence", "backdoor_binary", quarantineOp),
		"plugin clean":     batch("wp-content/plugins/example/main.php", infected, "backdoor_binary", cleanOp),
		"whole file":       batch("wp-content/plugins/example/includes/index.php", wholeFileShell, "obfuscated_php", quarantineOp),
		"restored file": func(t *testing.T) fileDryRun {
			d := batch("restore.php", "previously removed content", RemovedFileRestoredCheck, quarantineOp)(t)
			snapshot := actionlog.Stat(d.path)
			rememberRemovedFile(d.path, snapshot.Digest, snapshot.Size, "quarantine")
			d.finding = restoredFinding(d.path)
			return d
		},
		"yara quarantine": func(t *testing.T) fileDryRun {
			cfg, homes := fileResponseFixture(t, "")
			body := yaraScript(t, 2048)
			path := responseFile(t, homes, "alice", "kit.php", body).FilePath
			return fileDryRun{cfg, path, quarantineOp, testYARAFinding(t, acceptedYARAMatch(), path, body, hashBytes(body)), batchQuarantine(cfg)}
		},
		"yara clean": func(t *testing.T) fileDryRun {
			cfg, homes := fileResponseFixture(t, "")
			body := injectedYARAPlugin(t)
			path := responseFile(t, homes, "alice", "wp-content/plugins/example/main.php", body).FilePath
			return fileDryRun{cfg, path, cleanOp, testYARAFinding(t, acceptedYARAMatch(), path, body, hashBytes(body)), batchQuarantine(cfg)}
		},
		"inline signature": func(t *testing.T) fileDryRun {
			cfg, homes := fileResponseFixture(t, "")
			f := realtimeDropper(t, responseFile(t, homes, "alice", "drop.php", nil).FilePath)
			f.RealtimeFileResponse = new(atomic.Bool)
			data, err := os.ReadFile(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			return fileDryRun{cfg, f.FilePath, quarantineOp, f, func(fs []alert.Finding) ([]alert.Finding, []string) {
				return inlineAction(InlineQuarantineGatedIdentified(cfg, &fs[0], f.FilePath, data, nil))
			}}
		},
		"inline yara": func(t *testing.T) fileDryRun {
			cfg, homes := fileResponseFixture(t, "")
			body := yaraScript(t, 2048)
			path := responseFile(t, homes, "alice", "kit.php", body).FilePath
			f := testYARAFinding(t, acceptedYARAMatch(), path, body, hashBytes(body))
			f.Check, f.RealtimeFileResponse = "yara_match_realtime", new(atomic.Bool)
			return fileDryRun{cfg, path, quarantineOp, f, func(fs []alert.Finding) ([]alert.Finding, []string) {
				return inlineAction(InlineQuarantineGatedIdentified(cfg, &fs[0], path, body, nil))
			}}
		},
		"inline confirmed php": func(t *testing.T) fileDryRun {
			cfg, homes := fileResponseFixture(t, "")
			f := responseFile(t, homes, "alice", "shell.php", []byte(confirmedShell))
			f.Check, f.RealtimeFileResponse = "webshell_content_realtime", new(atomic.Bool)
			info, err := os.Lstat(f.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			return fileDryRun{cfg, f.FilePath, quarantineOp, f, func(fs []alert.Finding) ([]alert.Finding, []string) {
				return inlineAction(InlineQuarantineConfirmedPHPGatedIdentified(cfg, &fs[0], f.FilePath, []byte(confirmedShell), info))
			}}
		},
		"htaccess directive": func(t *testing.T) fileDryRun {
			cfg, homes := restoreFileResponseFixture(t, "")
			t.Cleanup(SetHtaccessBackupDirForTest(filepath.Join(quarantineDir, "pre_clean")))
			path := responseFile(t, homes, "alice", ".htaccess", []byte("Options -Indexes\nSecRuleEngine Off\n")).FilePath
			findings, _ := AuditHtaccessFile(path)
			if len(findings) == 0 {
				t.Fatal("fixture raised no finding")
			}
			return fileDryRun{cfg, path, cleanOp, findings[0], func(fs []alert.Finding) ([]alert.Finding, []string) {
				return AutoCleanHtaccess(cfg, fs), nil
			}}
		},
		"htaccess restored": func(t *testing.T) fileDryRun {
			cfg, homes := restoreFileResponseFixture(t, "")
			t.Cleanup(SetHtaccessBackupDirForTest(filepath.Join(quarantineDir, "pre_clean")))
			content := []byte("Options -Indexes\nSecRuleEngine Off\n")
			path := responseFile(t, homes, "alice", ".htaccess", content).FilePath
			if result := (SiteTarget{}).CleanHtaccessFile(path); !result.Success {
				t.Fatal(result.Error)
			}
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			return fileDryRun{cfg, path, cleanOp, restoredFinding(path), batchQuarantine(cfg)}
		},
		"shell startup file": shellLoaderDryRun("shell_startup_backdoor"),
		"crontab":            shellLoaderDryRun("suspicious_crontab"),
		"shield override": func(t *testing.T) fileDryRun {
			cfg, ini, list, f := shieldResponseFixture(t, "")
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("prelude list: %s", list)
				}
			})
			return fileDryRun{cfg, ini, cleanOp, f, func(fs []alert.Finding) ([]alert.Finding, []string) {
				return AutoNeutralizeShieldOverrides(cfg, fs)
			}}
		},
	}
}

func shellLoaderDryRun(check string) func(*testing.T) fileDryRun {
	return func(t *testing.T) fileDryRun {
		home, spool := shellTestDir(t), shellTestDir(t)
		restoreQuarantineDir(t)
		withShellCleanRoots(t, home, spool)
		htaccessBackupDirRoot = filepath.Join(quarantineDir, "pre_clean")
		path := filepath.Join(home, "alice", ".bashrc")
		if check == "suspicious_crontab" {
			path = filepath.Join(spool, "alice")
		}
		writeShellTestFile(t, path, testLoaderMarker+"\nMAILTO=\"\"\n", 0o600)
		cfg := shellCleanConfig(t)
		return fileDryRun{cfg, path, cleanOp, alert.Finding{Check: check, Severity: alert.Critical, FilePath: path}, func(fs []alert.Finding) ([]alert.Finding, []string) {
			return AutoCleanShellLoaders(cfg, fs), nil
		}}
	}
}

// hostState is every byte a file response can write: the site tree, the
// quarantine, the budgets with the Shield records, and the prelude list.
func (d fileDryRun) hostState(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{filepath.Dir(d.path), quarantineDir, d.cfg.StatePath, filepath.Dir(shieldPreludeListPath)} {
		if exists(dir) {
			maps.Copy(out, treeState(t, dir))
		} else {
			out[dir] = "absent"
		}
	}
	info, err := os.Lstat(d.path)
	if err != nil {
		t.Fatal(err)
	}
	out["target"] = fmt.Sprint(info.Mode(), info.ModTime(), fileResponseIdentity(info))
	return out
}

func requirePreview(t *testing.T, records []actionlog.Record, op, target string) actionlog.Record {
	t.Helper()
	if len(records) != 1 {
		t.Fatalf("records = %+v, want one preview", records)
	}
	rec := records[0]
	if rec.Result != actionlog.DryRun || rec.Op != op || rec.Target != target || rec.Reason == "" || rec.Error != "" {
		t.Fatalf("record = %+v, want a dry run of %s on %s with a reason", rec, op, target)
	}
	return rec
}

func TestDryRunFileResponsesChangeNothingUntilLive(t *testing.T) {
	for name, setup := range fileDryRunCases() {
		for setting, value := range heldSettings {
			t.Run(name+"/"+setting, func(t *testing.T) {
				d := setup(t)
				d.cfg.AutoResponse.DryRun = value
				sink := dryRunSink(t)
				before := d.hostState(t)
				findings := []alert.Finding{d.finding}

				// A scan, then alert delivery of the same report, then the next scan.
				for range 2 {
					if actions, fixed := d.respond(findings); len(actions) != 0 || len(fixed) != 0 {
						t.Fatalf("dry run returned actions %+v and fixed keys %v", actions, fixed)
					}
				}
				if actions, _ := d.respond([]alert.Finding{d.finding}); len(actions) != 0 {
					t.Fatalf("the next scan acted: %+v", actions)
				}

				if after := d.hostState(t); !maps.Equal(before, after) {
					t.Fatalf("dry run changed the host from\n%v\nto\n%v", before, after)
				}
				if findings[0].AutoFileResponseEvaluated || findings[0].RemediationStatus != "" {
					t.Error("a preview marked the finding as handled")
				}
				if event := d.finding.RealtimeFileResponse; event != nil && event.Load() {
					t.Error("a preview claimed the write event")
				}
				if rec := requirePreview(t, sink.records, d.op, d.path); rec.FindingID != alert.FindingID(d.finding) {
					t.Errorf("record finding ID = %q, want %q", rec.FindingID, alert.FindingID(d.finding))
				}

				// The report a preview left open is still acted on after a reload.
				goLive(d.cfg)
				actions, _ := d.respond(findings)
				if len(actions) != 1 || actions[0].Check != "auto_response" {
					t.Fatalf("live actions = %+v, want one", actions)
				}
				if data, err := os.ReadFile(d.path); err == nil && string(data) == before[d.path] {
					t.Error("the live response left the file as it was")
				}
				if !findings[0].AutoFileResponseEvaluated {
					t.Error("the live response left the finding open")
				}
			})
		}
	}
}

func TestLiveFileResponsesWriteNoPreview(t *testing.T) {
	for name, setup := range fileDryRunCases() {
		t.Run(name, func(t *testing.T) {
			d := setup(t)
			goLive(d.cfg)
			sink := dryRunSink(t)
			before, err := os.ReadFile(d.path)
			if err != nil {
				t.Fatal(err)
			}
			if actions, _ := d.respond([]alert.Finding{d.finding}); len(actions) != 1 {
				t.Fatalf("actions = %+v, want one", actions)
			}
			if after, err := os.ReadFile(d.path); err == nil && string(after) == string(before) {
				t.Error("the file was left as it was")
			}
			for _, rec := range sink.records {
				if rec.Result == actionlog.DryRun {
					t.Errorf("live response recorded a dry run: %+v", rec)
				}
			}
		})
	}
}

// A reload to dry run stops work that is already on its way, including an
// attempt waiting for its budget reservation.
func TestReloadToDryRunStopsPendingFileResponses(t *testing.T) {
	for name, setup := range fileDryRunCases() {
		for _, when := range []string{"before", "during admission", "live again during refund"} {
			t.Run(name+"/"+when, func(t *testing.T) {
				d := setup(t)
				goLive(d.cfg)
				prev := config.Active()
				t.Cleanup(func() { config.SetActive(prev) })
				live := *d.cfg
				config.SetActive(&live)
				held := live
				held.AutoResponse.DryRun = nil
				before := d.hostState(t)
				write := writeFileResponseState
				if when == "before" {
					config.SetActive(&held)
				} else {
					t.Cleanup(func() { writeFileResponseState = write })
					writeFileResponseState = func(path string, mode os.FileMode, v any) error {
						config.SetActive(&held)
						if when == "live again during refund" && len(v.(*fileResponseState).Attempts) == 0 {
							config.SetActive(&live)
						}
						return write(path, mode, v)
					}
				}
				findings := []alert.Finding{d.finding}
				TrackResponsePreviews(d.cfg, findings)
				actions, fixed := d.respond(findings)
				if len(actions) != 0 || len(fixed) != 0 || findings[0].AutoFileResponseEvaluated {
					t.Errorf("actions = %+v, fixed = %v, evaluated = %t", actions, fixed, findings[0].AutoFileResponseEvaluated)
				}
				if event := d.finding.RealtimeFileResponse; event != nil && event.Load() {
					t.Error("the write event stayed claimed")
				}
				for _, bucket := range []fileResponseBucket{quarantineResponseBucket, shieldResponseBucket} {
					st, err := readFileResponseState(filepath.Join(d.cfg.StatePath, bucket.state), time.Now())
					if err != nil || len(st.Attempts) != 0 {
						t.Errorf("%s keeps %+v, %v; want the reservation released", bucket.state, st, err)
					}
				}
				after := d.hostState(t)
				if after[d.path] != before[d.path] || after["target"] != before["target"] || after[quarantineDir] != before[quarantineDir] {
					t.Error("the file or the quarantine changed")
				}

				writeFileResponseState = write
				config.SetActive(&live)
				if name == "batch quarantine" {
					st := storeForConfig(t, d.cfg)
					st.Update(findings)
					TrackResponsePreviews(d.cfg, findings)
					if got := TakePreviewedResponses(d.cfg, st, findings, nil); len(got) != 1 {
						t.Error("the next queued copy will miss its live response")
					}
				}
				if actions, _ := d.respond(findings); len(actions) != 1 {
					t.Errorf("after going live again: %+v, want one action", actions)
				}
			})
		}
	}
}

func TestReloadToDryRunBeforeReservation(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "test.bin", []byte("test"))
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	withSiteWriteAccess(t, func() error {
		config.SetActive(&config.Config{})
		return nil
	})
	batch := []alert.Finding{f}
	before := treeState(t, cfg.StatePath)
	got := AutoQuarantineFiles(cfg, batch)
	if len(got) != 0 || batch[0].AutoFileResponseEvaluated || !exists(f.FilePath) {
		t.Fatalf("actions = %+v, evaluated = %t, file present = %t", got, batch[0].AutoFileResponseEvaluated, exists(f.FilePath))
	}
	if after := treeState(t, cfg.StatePath); !maps.Equal(before, after) {
		t.Fatalf("state changed from %v to %v after reload", before, after)
	}
}

func TestReloadToDryRunDuringPluginCheck(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "wp-content/plugins/example/example.php", []byte(hiddenAdminPluginSource))
	previous, listing := config.Active(), packageListing.Load()
	t.Cleanup(func() {
		config.SetActive(previous)
		packageListing.Store(listing)
	})
	config.SetActive(cfg)
	calls := 0
	SetPackageListing(func(string) (bool, bool) {
		calls++
		if calls == 2 {
			// The cleaner is checking whether the whole plugin can go.
			config.SetActive(&config.Config{})
		}
		return false, false
	})
	sink := dryRunSink(t)
	batch := []alert.Finding{f}
	got := AutoQuarantineFiles(cfg, batch)
	if calls != 2 || len(got) != 0 || batch[0].AutoFileResponseEvaluated || len(sink.records) != 0 {
		t.Errorf("lookups = %d, actions = %+v, evaluated = %t, records = %d", calls, got, batch[0].AutoFileResponseEvaluated, len(sink.records))
	}
	if exists(quarantineDir) {
		t.Error("the interrupted preview left a recovery copy")
	}
	assertResponseFile(t, f.FilePath, []byte(hiddenAdminPluginSource))
	st, err := readFileResponseState(filepath.Join(cfg.StatePath, quarantineResponseBucket.state), time.Now())
	if err != nil || len(st.Attempts) != 0 {
		t.Errorf("reservation was not released: %+v, %v", st, err)
	}
}

func TestReloadToDryRunWhileReadingQuarantineContent(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "test.bin", []byte("test"))
	info, err := os.Lstat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	f.RealtimeFileResponse = new(atomic.Bool)
	paused, attempted := runQuarantineAttempt(cfg, &f, f.FilePath, info, true, func() (judgedContent, error) {
		config.SetActive(&config.Config{})
		return judgedContent{}, nil
	}, func(judgedContent) error {
		t.Error("attempted quarantine after the reload")
		return nil
	})
	if paused != nil || attempted || f.AutoFileResponseEvaluated || f.RealtimeFileResponse.Load() || fileResponseAttempts(t, cfg.StatePath) != 0 {
		t.Errorf("pause = %+v, attempted = %t, evaluated = %t, claimed = %t, attempts = %d", paused, attempted, f.AutoFileResponseEvaluated, f.RealtimeFileResponse.Load(), fileResponseAttempts(t, cfg.StatePath))
	}
}

func TestReloadToDryRunDuringConfigRewrite(t *testing.T) {
	for _, name := range []string{"htaccess directive", "shield override"} {
		t.Run(name, func(t *testing.T) {
			d := fileDryRunCases()[name](t)
			before, err := os.ReadFile(d.path)
			if err != nil {
				t.Fatal(err)
			}
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			config.SetActive(d.cfg)
			withFixAfterPathResolved(t, func(string) { config.SetActive(&config.Config{}) })
			sink := dryRunSink(t)
			batch := []alert.Finding{d.finding}
			actions, fixed := d.respond(batch)
			if !ResponseDryRun(d.cfg) {
				t.Fatal("did not reach the rewrite")
			}
			if len(actions) != 0 || len(fixed) != 0 || batch[0].AutoFileResponseEvaluated || len(sink.records) != 0 {
				t.Errorf("actions = %+v, fixed = %v, evaluated = %t, records = %+v", actions, fixed, batch[0].AutoFileResponseEvaluated, sink.records)
			}
			assertResponseFile(t, d.path, before)
			if ShieldOverridesRecorded(d.cfg.StatePath) || exists(htaccessBackupDirRoot) {
				t.Error("the cancelled response saved settings or a backup")
			}
			for _, bucket := range []fileResponseBucket{quarantineResponseBucket, shieldResponseBucket} {
				st, err := readFileResponseState(filepath.Join(d.cfg.StatePath, bucket.state), time.Now())
				if err != nil || len(st.Attempts) != 0 {
					t.Errorf("%s keeps %+v, %v", bucket.state, st, err)
				}
			}
		})
	}
}

func TestDryRunSkipsIneligibleConfigFiles(t *testing.T) {
	for _, name := range []string{"htaccess directive", "shield override"} {
		t.Run(name, func(t *testing.T) {
			d := fileDryRunCases()[name](t)
			d.cfg.AutoResponse.DryRun = nil
			if err := os.Chmod(d.path, os.ModeSticky|0o600); err != nil {
				t.Fatal(err)
			}
			sink := dryRunSink(t)
			if acts, fixed := d.respond([]alert.Finding{d.finding}); len(sink.records) != 0 || len(acts)+len(fixed) != 0 {
				t.Errorf("preview of ineligible file: records = %+v, actions = %+v, fixed = %v", sink.records, acts, fixed)
			}
		})
	}
}

func TestDryRunSkipsPathsTheLiveResponseRefuses(t *testing.T) {
	for name, setup := range fileDryRunCases() {
		t.Run(name, func(t *testing.T) {
			d := setup(t)
			d.cfg.AutoResponse.DryRun = nil
			sink := dryRunSink(t)
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
			if actions, _ := d.respond([]alert.Finding{d.finding}); len(actions) != 0 {
				t.Errorf("actions = %+v, want none", actions)
			}
			if len(sink.records) != 0 {
				t.Errorf("records = %+v for a read-only directory", sink.records)
			}
		})
	}
}

func TestDryRunFileResponsesHonorSwitchesAndSuppressions(t *testing.T) {
	for name, setup := range fileDryRunCases() {
		for _, why := range []string{"response off", "switches off", "observe", "muted", "unreadable rules"} {
			t.Run(name+"/"+why, func(t *testing.T) {
				d := setup(t)
				d.cfg.AutoResponse.DryRun = nil
				switch why {
				case "response off":
					d.cfg.AutoResponse.Enabled = false
				case "switches off":
					d.cfg.AutoResponse.QuarantineFiles, d.cfg.AutoResponse.CleanHtaccess = false, false
				case "observe":
					d.cfg.Mode = config.ModeObserve
				case "muted":
					rules := []state.SuppressionRule{{Check: d.finding.Check}}
					if err := storeForConfig(t, d.cfg).SaveSuppressions(rules); err != nil {
						t.Fatal(err)
					}
				case "unreadable rules":
					if err := os.WriteFile(filepath.Join(d.cfg.StatePath, "suppressions.json"), []byte("{"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				sink := dryRunSink(t)
				findings := []alert.Finding{d.finding}
				actions, _ := d.respond(findings)
				if len(sink.records) != 0 || findings[0].AutoFileResponseEvaluated {
					t.Errorf("records = %+v, evaluated = %t", sink.records, findings[0].AutoFileResponseEvaluated)
				}
				if why != "unreadable rules" && len(actions) != 0 {
					t.Errorf("actions = %+v, want none", actions)
				}
			})
		}
	}
}

// Several checks can report one file. A preview for the first must leave the
// others open as well.
func TestDryRunLeavesEveryReportOfAFileOpen(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	cfg.AutoResponse.DryRun = nil
	sink := dryRunSink(t)
	f := responseFile(t, homes, "alice", "source.bin", []byte("test evidence"))
	other := f
	other.Check = "new_webshell_file"
	findings := []alert.Finding{f, other}
	if actions := AutoQuarantineFiles(cfg, findings); len(actions) != 0 || findings[0].AutoFileResponseEvaluated || findings[1].AutoFileResponseEvaluated {
		t.Fatalf("actions = %+v, findings = %+v", actions, findings)
	}
	requirePreview(t, sink.records, quarantineOp, f.FilePath)

	goLive(cfg)
	if actions := AutoQuarantineFiles(cfg, findings[1:]); len(actions) != 1 || exists(f.FilePath) {
		t.Fatalf("live actions = %+v", actions)
	}
}

// The batch marks a report before the attempt, so a reload between the two has
// to clear the mark.
func TestReloadToDryRunClearsTheMarkOfAPlannedQuarantine(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	dryRunSink(t)
	f := responseFile(t, homes, "alice", "source.bin", []byte("test evidence"))
	info, err := os.Lstat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	f.AutoFileResponseEvaluated = true
	cfg.AutoResponse.DryRun = nil
	_, attempted := runQuarantineAttempt(cfg, &f, f.FilePath, info, false, func() (judgedContent, error) {
		return judgedContent{}, nil
	}, func(judgedContent) error {
		t.Error("dry run applied the response")
		return nil
	})
	if attempted || f.AutoFileResponseEvaluated {
		t.Errorf("attempted = %t, evaluated = %t", attempted, f.AutoFileResponseEvaluated)
	}
}

// The cleaner's own refusals are not previewed: a live run leaves such a file.
func TestDryRunRecordsNothingForAFileTheCleanerRefuses(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	cfg.AutoResponse.DryRun = nil
	f := responseFile(t, homes, "alice", "wp-content/plugins/example/main.php", []byte("<?php\necho 'site';\n"))
	sink := dryRunSink(t)
	for range 2 {
		if actions := AutoQuarantineFiles(cfg, []alert.Finding{f}); len(actions) != 0 || len(sink.records) != 0 {
			t.Fatalf("actions = %+v, records = %+v", actions, sink.records)
		}
	}
	// New content at the same path gets its own judgement.
	infected := "<?php\n@include('/tmp/payload.php');\necho 'site';\n"
	if err := os.WriteFile(f.FilePath, []byte(infected), 0o600); err != nil {
		t.Fatal(err)
	}
	AutoQuarantineFiles(cfg, []alert.Finding{f})
	requirePreview(t, sink.records, cleanOp, f.FilePath)
	assertResponseFile(t, f.FilePath, []byte(infected))
}

// Judging a file can take seconds and hard links to it are free, so without a
// limit one account could hold up every scan and alert delivery.
func TestDryRunJudgesNoMoreFilesThanLiveWould(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "  max_file_actions_per_hour: 5\n  max_file_actions_per_account_per_hour: 2\n")
	cfg.AutoResponse.DryRun = nil
	now, sink := withPreviewClock(t)
	infected := []byte("<?php\n@include('/tmp/payload.php');\necho 'site';\n")
	var findings []alert.Finding
	for i := range 4 {
		findings = append(findings, responseFile(t, homes, "alice", fmt.Sprintf("wp-content/plugins/example/p%d.php", i), infected))
	}
	findings = append(findings, responseFile(t, homes, "bob", "source.bin", []byte("test evidence")))
	scan := func(want ...int) {
		t.Helper()
		sink.records = nil
		AutoQuarantineFiles(cfg, findings)
		var got, paths []string
		for _, rec := range sink.records {
			got = append(got, rec.Target)
		}
		for _, i := range want {
			paths = append(paths, findings[i].FilePath)
		}
		if !slices.Equal(got, paths) {
			t.Fatalf("previewed %v, want %v", got, paths)
		}
	}
	scan(0, 1, 4)
	scan()
	*now = now.Add(time.Hour)
	scan(2, 3)

	// Recorded files need no second look, so the host limit goes to new ones.
	*now = now.Add(time.Hour)
	for _, account := range []string{"carol", "dave", "erin", "frank", "grace", "heidi"} {
		findings = append(findings, responseFile(t, homes, account, "source.bin", []byte("test evidence")))
	}
	scan(5, 6, 7, 8, 9)
}

func TestConcurrentDryRunJudgesSameFileOnce(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "  max_file_actions_per_account_per_hour: 2\n")
	cfg.AutoResponse.DryRun = nil
	sink := dryRunSink(t)
	f := responseFile(t, homes, "alice", "wp-content/plugins/example/p.php", []byte("<?php\n@include('/tmp/payload.php');\necho 'site';\n"))
	other := responseFile(t, homes, "alice", "next.bin", []byte("other evidence"))
	listing := packageListing.Load()
	t.Cleanup(func() { packageListing.Store(listing) })
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	SetPackageListing(func(string) (bool, bool) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return true, true
	})
	run := func() { AutoQuarantineFiles(cfg, []alert.Finding{f}) }
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	select {
	case <-started:
	case <-done:
		t.Fatal("first preview skipped the package check")
	}
	var copies sync.WaitGroup
	for range 8 {
		copies.Go(run)
	}
	copies.Wait()
	close(release)
	<-done
	requirePreview(t, sink.records, cleanOp, f.FilePath)
	if got := calls.Load(); got != 1 {
		t.Errorf("same file judged %d times", got)
	}
	sink.records = nil
	AutoQuarantineFiles(cfg, []alert.Finding{other})
	requirePreview(t, sink.records, quarantineOp, other.FilePath)
}

func TestDryRunWeakSignatureDoesNotHideAnotherDetector(t *testing.T) {
	d := fileDryRunCases()["batch quarantine"](t)
	d.cfg.AutoResponse.DryRun = nil
	d.cfg.AutoResponse.MaxFileActionsPerAccountPerHour = 1
	sink := dryRunSink(t)
	weak := d.finding
	weak.Check, weak.Details = "signature_match_realtime", "Category: dropper"
	d.respond([]alert.Finding{weak, d.finding})
	rec := requirePreview(t, sink.records, d.op, d.path)
	if rec.FindingID != alert.FindingID(d.finding) {
		t.Errorf("recorded a weak signature: %+v", rec)
	}
}

func TestDryRunKeepsFileContentOutOfActionLog(t *testing.T) {
	for _, name := range []string{"plugin clean", "batch quarantine"} {
		t.Run(name, func(t *testing.T) {
			d := fileDryRunCases()[name](t)
			d.cfg.AutoResponse.DryRun = nil
			d.finding.Message = "detected @include('/tmp/payload.php')"
			sink := dryRunSink(t)
			d.respond([]alert.Finding{d.finding})
			rec := requirePreview(t, sink.records, d.op, d.path)
			if strings.Contains(rec.Reason, "payload.php") {
				t.Error("file preview copied untrusted code into the action log")
			}
		})
	}
}

func TestDryRunSkipsClaimedRealtimeEvent(t *testing.T) {
	d := fileDryRunCases()["inline signature"](t)
	d.cfg.AutoResponse.DryRun = nil
	d.finding.RealtimeFileResponse.Store(true)
	sink := dryRunSink(t)
	d.respond([]alert.Finding{d.finding})
	AutoQuarantineFiles(d.cfg, []alert.Finding{d.finding})
	if len(sink.records) != 0 || !d.finding.RealtimeFileResponse.Load() {
		t.Fatalf("preview of claimed event: %+v", sink.records)
	}
}

// Counting records alone misses expensive reads before the preview limit.
func TestDryRunStopsBeforeOpeningMoreFiles(t *testing.T) {
	cases := fileDryRunCases()
	cases["permissions"] = func(t *testing.T) fileDryRun {
		cfg, f := looseFinding(t)
		return fileDryRun{cfg, f.FilePath, "respond.enforce_permissions", f, func(fs []alert.Finding) ([]alert.Finding, []string) {
			return AutoFixPermissions(cfg, fs)
		}}
	}
	cases["wp cron"] = func(t *testing.T) fileDryRun {
		path, root := wpCronTestEnv(t, sampleWPConfig)
		withMockCmd(t, (&crontabRecorder{}).mock())
		cfg := wpCronMigrateConfig()
		cfg.AccountRoots = []string{root}
		return fileDryRun{cfg, path, "respond.fix_wp_cron", wpCronFinding(path), func(fs []alert.Finding) ([]alert.Finding, []string) {
			return AutoFixWPCron(cfg, fs)
		}}
	}
	for name, setup := range cases {
		for _, why := range []string{"hourly limit", "already recorded"} {
			t.Run(name+"/"+why, func(t *testing.T) {
				sink := dryRunSink(t)
				if why == "hourly limit" {
					seed := cases["batch quarantine"](t)
					seed.cfg.AutoResponse.DryRun = nil
					seed.respond([]alert.Finding{seed.finding})
					requirePreview(t, sink.records, seed.op, seed.path)
				}
				d := setup(t)
				sink.records = nil
				d.cfg.AutoResponse.DryRun = nil
				if why == "hourly limit" {
					d.cfg.AutoResponse.MaxFileActionsPerHour = 1
				} else {
					d.respond([]alert.Finding{d.finding})
					requirePreview(t, sink.records, d.op, d.path)
				}
				sink.records = nil
				fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = unix.Close(fd) }()
				if _, err := unix.InotifyAddWatch(fd, d.path, unix.IN_OPEN); err != nil {
					t.Fatal(err)
				}
				fs := []alert.Finding{d.finding}
				actions, fixed := d.respond(fs)
				if _, err := unix.Read(fd, make([]byte, 4096)); !errors.Is(err, unix.EAGAIN) {
					t.Errorf("preview opened %s or watch failed: %v", d.path, err)
				}
				if len(actions) != 0 || len(fixed) != 0 || len(sink.records) != 0 || fs[0].AutoFileResponseEvaluated {
					t.Errorf("actions = %+v, fixed = %v, records = %+v, evaluated = %t", actions, fixed, sink.records, fs[0].AutoFileResponseEvaluated)
				}
			})
		}
	}
}

func TestDryRunSkipsChangedInlinePHP(t *testing.T) {
	d := fileDryRunCases()["inline confirmed php"](t)
	d.cfg.AutoResponse.DryRun = nil
	if err := os.WriteFile(d.path, []byte(strings.Repeat("x", len(confirmedShell))), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := dryRunSink(t)
	d.respond([]alert.Finding{d.finding})
	if len(sink.records) != 0 {
		t.Fatalf("previewed different bytes at the same path: %+v", sink.records)
	}
}

func TestFullPreviewMemorySkipsPackageLookup(t *testing.T) {
	d := fileDryRunCases()["plugin clean"](t)
	d.cfg.AutoResponse.DryRun = nil
	now, sink := withPreviewClock(t)
	for i := range responsePreviewLimit {
		preview(fmt.Sprintf("pid %d", i))
	}
	sink.records = nil
	listing := packageListing.Load()
	t.Cleanup(func() { packageListing.Store(listing) })
	lookups := 0
	SetPackageListing(func(string) (bool, bool) {
		lookups++
		return true, true
	})
	d.respond([]alert.Finding{d.finding})
	if lookups != 0 || len(sink.records) != 0 {
		t.Errorf("lookups = %d, records = %+v with full memory", lookups, sink.records)
	}
	*now = now.Add(responsePreviewRepeat)
	d.respond([]alert.Finding{d.finding})
	requirePreview(t, sink.records, cleanOp, d.path)
}

func TestDryRunSkipsChangedContent(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	cfg.AutoResponse.DryRun = nil
	body := yaraScript(t, 2048)
	path := responseFile(t, homes, "alice", "kit.php", body).FilePath
	f := testYARAFinding(t, acceptedYARAMatch(), path, body, hashBytes(body))
	if err := os.WriteFile(path, yaraScript(t, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := dryRunSink(t)
	AutoQuarantineFiles(cfg, []alert.Finding{f})
	if len(sink.records) != 0 {
		t.Fatalf("records = %+v for content the rule never judged", sink.records)
	}
}

// An operator asks for these by hand, so the dry run of automatic response
// does not hold them.
func TestManualFileActionsIgnoreDryRun(t *testing.T) {
	cfg, homes := restoreFileResponseFixture(t, "")
	cfg.AutoResponse.DryRun = nil
	prev := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prev) })
	t.Cleanup(SetHtaccessBackupDirForTest(t.TempDir()))
	withFixPermissionsAllowedRoots(t, homes)

	infected := responseFile(t, homes, "alice", "main.php", []byte("<?php\n@include('/tmp/payload.php');\necho 'site';\n")).FilePath
	if res := CleanInfectedFile(infected); !res.Cleaned {
		t.Errorf("manual clean = %+v", res)
	}
	htaccess := responseFile(t, homes, "alice", ".htaccess", []byte("SecRuleEngine Off\nOptions -Indexes\n")).FilePath
	if res := (SiteTarget{}).CleanHtaccessFile(htaccess); !res.Success {
		t.Errorf("manual .htaccess clean = %+v", res)
	}
	loose := responseFile(t, homes, "alice", "loose.php", []byte("<?php")).FilePath
	if err := os.Chmod(loose, 0o666); err != nil {
		t.Fatal(err)
	}
	if res := (SiteTarget{}).ApplyFix(context.Background(), "world_writable_php", "", "", loose); !res.Success {
		t.Errorf("manual chmod = %+v", res)
	}
	if info, err := os.Stat(loose); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}
	moved := responseFile(t, homes, "alice", "shell.php", []byte(confirmedShell))
	moved.Check = "webshell"
	if res, eligible := (SiteTarget{}).QuarantineFindingFile(moved); !eligible || !res.Success || exists(moved.FilePath) {
		t.Errorf("manual quarantine = %+v, eligible = %t", res, eligible)
	}
}

func looseFinding(t *testing.T) (*config.Config, alert.Finding) {
	t.Helper()
	dir := realTempDir(t)
	withFixPermissionsAllowedRoots(t, dir)
	path := filepath.Join(dir, "loose.php")
	if err := os.WriteFile(path, []byte("<?php"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.EnforcePermissions = true, true
	return cfg, alert.Finding{Check: "world_writable_php", Severity: alert.High, FilePath: path, Message: "World-writable PHP file"}
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != want {
		t.Fatalf("mode of %s = %v, %v; want %o", path, info.Mode(), err, want)
	}
}

func TestDryRunPermissions(t *testing.T) {
	for setting, value := range heldSettings {
		t.Run(setting, func(t *testing.T) {
			cfg, f := looseFinding(t)
			cfg.AutoResponse.DryRun = value
			sink := dryRunSink(t)
			for range 2 {
				if actions, fixed := AutoFixPermissions(cfg, []alert.Finding{f}); len(actions) != 0 || len(fixed) != 0 {
					t.Fatalf("actions = %+v, fixed = %v", actions, fixed)
				}
			}
			requireMode(t, f.FilePath, 0o666)
			if rec := requirePreview(t, sink.records, "respond.enforce_permissions", f.FilePath); !strings.Contains(rec.Reason, "666") {
				t.Errorf("reason = %q, want the old mode", rec.Reason)
			}

			goLive(cfg)
			if actions, fixed := AutoFixPermissions(cfg, []alert.Finding{f}); len(actions) != 1 || !slices.Equal(fixed, []string{f.Key()}) {
				t.Fatalf("live actions = %+v, fixed = %v", actions, fixed)
			}
			requireMode(t, f.FilePath, 0o644)
			if len(sink.records) != 1 {
				t.Errorf("records = %+v, want only the preview", sink.records)
			}
		})
	}
}

func TestDryRunPermissionsWithNothingToFix(t *testing.T) {
	for _, why := range []string{"already safe", "read-only", "switch off", "muted"} {
		t.Run(why, func(t *testing.T) {
			cfg, f := looseFinding(t)
			switch why {
			case "already safe":
				if err := os.Chmod(f.FilePath, 0o640); err != nil {
					t.Fatal(err)
				}
			case "read-only":
				withSiteWriteAccess(t, func() error { return syscall.EROFS })
			case "switch off":
				cfg.AutoResponse.EnforcePermissions = false
			case "muted":
				if err := storeForConfig(t, cfg).SaveSuppressions([]state.SuppressionRule{{Check: f.Check}}); err != nil {
					t.Fatal(err)
				}
			}
			sink := dryRunSink(t)
			if actions, fixed := AutoFixPermissions(cfg, []alert.Finding{f}); len(actions) != 0 || len(fixed) != 0 {
				t.Fatalf("dry run returned actions %+v and dismissal keys %v", actions, fixed)
			}
			if len(sink.records) != 0 {
				t.Fatalf("records = %+v", sink.records)
			}
		})
	}
}

func TestReloadToDryRunStopsPermissionFix(t *testing.T) {
	cfg, f := looseFinding(t)
	goLive(cfg)
	prev := config.Active()
	config.SetActive(&config.Config{})
	t.Cleanup(func() { config.SetActive(prev) })
	if actions, fixed := AutoFixPermissions(cfg, []alert.Finding{f}); len(actions) != 0 || len(fixed) != 0 {
		t.Fatalf("actions = %+v, fixed = %v", actions, fixed)
	}
	requireMode(t, f.FilePath, 0o666)
}

func TestReloadToDryRunStopsPackagePermissionFix(t *testing.T) {
	cfg := liveCfg()
	cfg.StatePath = t.TempDir()
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(cfg)
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	packageOwning(t, "100755", path)
	before := beforePrivilegeBitsChange
	t.Cleanup(func() { beforePrivilegeBitsChange = before })
	beforePrivilegeBitsChange = func() { config.SetActive(&config.Config{}) }
	sink := captureActions(t)
	results := RemoveAddedPrivilegeBits(t.Context(), almaHost, sudoFile(path), cfg)
	if len(results) != 1 || results[0].Status != string(actionlog.DryRun) || fileMode(t, path)&os.ModeSetuid == 0 {
		t.Errorf("results = %+v, mode = %v", results, fileMode(t, path))
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.DryRun || sink.records[0].Target != path || sink.records[0].Op != "respond.remove_privilege_bits" {
		t.Errorf("records = %+v, want a package permission preview", sink.records)
	}
	stubPrivilegeBitsWorker(t, func([]PrivilegeBitsFile) ([]PrivilegeBitsResult, error) {
		t.Error("launched a live worker after reload")
		return nil, nil
	})
	if actions, fixed := AutoRemovePrivilegeBits(t.Context(), cfg, []alert.Finding{privilegeFinding(path)}); len(actions) != 0 || len(fixed) != 0 {
		t.Errorf("actions = %+v, fixed = %v", actions, fixed)
	}
}

func TestReloadToDryRunStopsAutomaticVirtualPatch(t *testing.T) {
	for _, when := range []string{"before scan", "before commit"} {
		t.Run(when, func(t *testing.T) {
			dryRunSink(t)
			cfg := &config.Config{StatePath: t.TempDir()}
			cfg.AutoResponse.Enabled, cfg.AutoResponse.VirtualPatchExposedFiles = true, config.VirtualPatchAuto
			cfg.AutoResponse.DryRun = new(false)
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			config.SetActive(cfg)
			dir := filepath.Join(vpTestEnv(t), "site")
			path := filepath.Join(dir, "info.php")
			mustWrite(t, path, "sample")
			if when == "before scan" {
				config.SetActive(&config.Config{})
			} else {
				virtualPatchBeforeCommitForTest = func(string, string) { config.SetActive(&config.Config{}) }
			}
			actions := AutoVirtualPatchExposedFiles(cfg, []alert.Finding{vpFinding("web_exposed_phpinfo", path)})
			if !config.Active().AutoResponseDryRunEnabled() || exists(filepath.Join(dir, ".htaccess")) {
				t.Fatalf("automatic patch was not held, actions = %+v", actions)
			}
			if when == "before scan" && (len(actions) != 1 || !strings.Contains(actions[0].Message, "(preview)")) {
				t.Errorf("expected a preview, got %+v", actions)
			}
			if when == "before commit" && len(actions) != 0 {
				t.Errorf("cancelled patch returned %+v", actions)
			}
			if res := VirtualPatchExposedFile(path); !res.Success {
				t.Errorf("manual patch failed: %+v", res)
			}
		})
	}
}

func TestDryRunBoundsAutomaticVirtualPatch(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.VirtualPatchExposedFiles = true, config.VirtualPatchAuto
	cfg.AutoResponse.MaxFileActionsPerHour = 1
	root := vpTestEnv(t)
	dryRunSink(t)
	var findings []alert.Finding
	for _, name := range []string{"a", "b", "c"} {
		path := filepath.Join(root, name, "info.php")
		mustWrite(t, path, "sample")
		findings = append(findings, vpFinding("web_exposed_phpinfo", path))
	}
	if got := AutoVirtualPatchExposedFiles(cfg, findings); len(got) != 1 || !strings.Contains(got[0].Message, "(preview)") {
		t.Errorf("automatic previews = %d, want one", len(got))
	}
	if got := VirtualPatchExposedFindings(cfg, findings, false); len(got) != len(findings) {
		t.Errorf("manual previews = %d, want %d", len(got), len(findings))
	}
}

func TestDryRunPackagePermissionPreviewOnce(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	packageOwning(t, "100755", path)
	sink := dryRunSink(t)
	for range 2 {
		results := RemoveAddedPrivilegeBits(t.Context(), almaHost, sudoFile(path), &config.Config{})
		if len(results) != 1 || results[0].Status != string(actionlog.DryRun) {
			t.Fatalf("want a package permission preview, got %+v", results)
		}
	}
	if len(sink.records) != 1 || sink.records[0].Result != actionlog.DryRun || sink.records[0].Target != path {
		t.Errorf("want one package permission preview, got %+v", sink.records)
	}
}

func TestDryRunWPCron(t *testing.T) {
	for setting, value := range heldSettings {
		t.Run(setting, func(t *testing.T) {
			cfgPath, _ := wpCronTestEnv(t, sampleWPConfig)
			rec := &crontabRecorder{}
			withMockCmd(t, rec.mock())
			cfg := wpCronMigrateConfig()
			cfg.AccountRoots = []string{filepath.Dir(cfgPath)}
			cfg.AutoResponse.DryRun = value
			sink := dryRunSink(t)
			f := wpCronFinding(cfgPath)
			for range 2 {
				if actions, fixed := AutoFixWPCron(cfg, []alert.Finding{f}); len(actions) != 0 || len(fixed) != 0 {
					t.Fatalf("actions = %+v, fixed = %v", actions, fixed)
				}
			}
			assertResponseFile(t, cfgPath, []byte(sampleWPConfig))
			if rec.installCalls != 0 {
				t.Fatalf("dry run installed %d crontabs", rec.installCalls)
			}
			requirePreview(t, sink.records, "respond.fix_wp_cron", cfgPath)

			goLive(cfg)
			if actions, fixed := AutoFixWPCron(cfg, []alert.Finding{f}); len(actions) != 1 || len(fixed) != 1 {
				t.Fatalf("live actions = %+v, fixed = %v", actions, fixed)
			}
			if data, _ := os.ReadFile(cfgPath); !wpCronHasActiveDisableDefine(data) || rec.installCalls != 1 {
				t.Fatalf("live run installed %d crontabs, config %q", rec.installCalls, data)
			}
		})
	}
}

func TestDryRunWPCronWithNothingToChange(t *testing.T) {
	cfgPath, docroot := wpCronTestEnv(t, sampleWPConfig)
	rec := &crontabRecorder{}
	withMockCmd(t, rec.mock())
	cfg := wpCronMigrateConfig()
	cfg.AccountRoots = []string{docroot}
	goLive(cfg)
	f := wpCronFinding(cfgPath)
	if actions, _ := AutoFixWPCron(cfg, []alert.Finding{f}); len(actions) != 1 {
		t.Fatalf("setup actions = %+v", actions)
	}
	rec.existing = rec.lastInstalled
	cfg.AutoResponse.DryRun = nil
	sink := dryRunSink(t)
	if actions, fixed := AutoFixWPCron(cfg, []alert.Finding{f}); len(actions) != 0 || len(fixed) != 0 || len(sink.records) != 0 {
		t.Fatalf("actions = %+v, fixed = %v, records = %+v", actions, fixed, sink.records)
	}
}

func TestReloadToDryRunStopsWPCron(t *testing.T) {
	cfgPath, docroot := wpCronTestEnv(t, sampleWPConfig)
	rec := &crontabRecorder{}
	mock := rec.mock()
	read := mock.runContextStdout
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	// The reload lands while CSM reads the account's crontab.
	mock.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		config.SetActive(&config.Config{})
		return read(ctx, name, args...)
	}
	withMockCmd(t, mock)
	cfg := wpCronMigrateConfig()
	cfg.AccountRoots = []string{docroot}
	goLive(cfg)
	if actions, fixed := AutoFixWPCron(cfg, []alert.Finding{wpCronFinding(cfgPath)}); len(actions) != 0 || len(fixed) != 0 {
		t.Fatalf("actions = %+v, fixed = %v", actions, fixed)
	}
	assertResponseFile(t, cfgPath, []byte(sampleWPConfig))
	if rec.installCalls != 0 {
		t.Fatalf("installed %d crontabs after the reload", rec.installCalls)
	}
}

func TestReloadToDryRunWhilePreparingWPCron(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("cron installed=%t", existing), func(t *testing.T) {
			path, root := wpCronTestEnv(t, sampleWPConfig)
			rec := &crontabRecorder{}
			withMockCmd(t, rec.mock())
			cfg := wpCronMigrateConfig()
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			config.SetActive(cfg)
			opts := WPCronFixOptions{PHPBin: "/usr/local/bin/php", IntervalMinutes: 15}
			if existing {
				rec.existing = wpCronJobMarker + root + "\n" + wpCronJobLine("alice", root, opts) + "\n"
			}
			opts.mayChange = func() bool {
				allowed := !ResponseDryRun(cfg)
				// Permission was granted after reading the crontab, then
				// revoked while CSM prepared the change.
				config.SetActive(&config.Config{})
				return allowed
			}
			res := FixDisableWPCronInRoots(path, []string{root}, opts)
			if !ResponseDryRun(cfg) || res.Success || rec.installCalls != 0 {
				t.Errorf("result = %+v, installs = %d", res, rec.installCalls)
			}
			assertResponseFile(t, path, []byte(sampleWPConfig))
		})
	}
}

func TestDryRunWPCronMigration(t *testing.T) {
	const docroot = "/home/alice/public_html"
	legacy := "# CSM WP-Cron " + docroot + "\n*/5 * * * * cd '" + docroot + "' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	for setting, value := range heldSettings {
		t.Run(setting, func(t *testing.T) {
			spool := t.TempDir()
			withWPCronSpoolDirs(t, spool)
			if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(legacy), 0o600); err != nil {
				t.Fatal(err)
			}
			mock := &migrateCrontabMock{crontabs: map[string]string{"alice": legacy}, installs: map[string]string{}}
			withMockCmd(t, mock.mock())
			cfg := wpCronMigrateConfig()
			cfg.AutoResponse.DryRun = value
			sink := dryRunSink(t)
			if n := mustMigrateWPCronCrontabs(t, cfg); n != 0 || len(mock.installs) != 0 {
				t.Fatalf("dry run upgraded %d, installed %v", n, mock.installs)
			}
			requirePreview(t, sink.records, "respond.fix_wp_cron", docroot+"/wp-config.php")

			goLive(cfg)
			if n := mustMigrateWPCronCrontabs(t, cfg); n != 1 || len(mock.installs) != 1 {
				t.Fatalf("live run upgraded %d, installed %v", n, mock.installs)
			}
			cfg.AutoResponse.DryRun = value
			sink.records = nil
			if mustMigrateWPCronCrontabs(t, cfg); len(sink.records) != 0 {
				t.Fatalf("records = %+v for a current crontab", sink.records)
			}
		})
	}
}

// A spool owner can put any account's name in a managed marker.
func TestDryRunWPCronMigrationLimitsReadsByOwner(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	var legacy string
	for _, root := range []string{"/home/alice/site", "/home/bob/site", "/home/carol/site"} {
		legacy += "# CSM WP-Cron " + root + "\n*/5 * * * * cd '" + root + "' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	}
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	crontabs := &migrateCrontabMock{crontabs: map[string]string{"alice": legacy}, installs: map[string]string{}}
	mock := crontabs.mock()
	read, reads := mock.runContextStdout, 0
	mock.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "crontab" {
			reads++
		}
		return read(ctx, name, args...)
	}
	withMockCmd(t, mock)
	cfg := wpCronMigrateConfig()
	cfg.AutoResponse.DryRun = nil
	cfg.AutoResponse.MaxFileActionsPerAccountPerHour = 1
	sink := dryRunSink(t)
	if n := mustMigrateWPCronCrontabs(t, cfg); n != 0 || reads != 1 || len(crontabs.installs) != 0 {
		t.Fatalf("upgraded %d, reads %d, installs %v", n, reads, crontabs.installs)
	}
	requirePreview(t, sink.records, "respond.fix_wp_cron", "/home/alice/site/wp-config.php")
}

func TestReloadToDryRunStopsWPCronMigration(t *testing.T) {
	const docroot = "/home/alice/public_html"
	legacy := "# CSM WP-Cron " + docroot + "\n*/5 * * * * cd '" + docroot + "' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	crontabs := &migrateCrontabMock{crontabs: map[string]string{"alice": legacy}, installs: map[string]string{}}
	mock := crontabs.mock()
	read := mock.runContextStdout
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	mock.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		config.SetActive(&config.Config{})
		return read(ctx, name, args...)
	}
	withMockCmd(t, mock)
	cfg := wpCronMigrateConfig()
	goLive(cfg)
	if n := mustMigrateWPCronCrontabs(t, cfg); n != 0 || len(crontabs.installs) != 0 {
		t.Fatalf("upgraded %d, installed %v after the reload", n, crontabs.installs)
	}
}

// startShell runs a copy of the shell outside the system directories, which
// automatic kill accepts as a target.
func startShell(t *testing.T) (pid int, exited <-chan struct{}) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("CSM stops no process of root")
	}
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(realTempDir(t), "worker")
	if err := os.WriteFile(path, shell, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-c", "read line")
	cmd.Args[0] = "sh"
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// CSM stops only a process that clearly started before the finding.
	time.Sleep(100 * time.Millisecond)
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
	return cmd.Process.Pid, done
}

func requireRunning(t *testing.T, exited <-chan struct{}) {
	t.Helper()
	select {
	case <-exited:
		t.Fatal("the process was stopped")
	case <-time.After(200 * time.Millisecond):
	}
}

func killConfig(t *testing.T) *config.Config {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.KillProcesses = true, true
	return cfg
}

func TestDryRunKillSparesProcess(t *testing.T) {
	for setting, value := range heldSettings {
		t.Run(setting, func(t *testing.T) {
			pid, exited := startShell(t)
			cfg := killConfig(t)
			cfg.AutoResponse.DryRun = value
			sink := dryRunSink(t)
			findings := []alert.Finding{{Check: "suspicious_process", Severity: alert.Critical, PID: pid, Timestamp: time.Now()}}
			for range 2 {
				if actions := AutoKillProcesses(context.Background(), cfg, findings); len(actions) != 0 {
					t.Fatalf("actions = %+v", actions)
				}
			}
			requireRunning(t, exited)
			if findings[0].AutoProcessResponseEvaluated {
				t.Error("a preview marked the finding as handled")
			}
			rec := requirePreview(t, sink.records, "respond.kill_process", fmt.Sprintf("pid %d", pid))
			if rec.FindingID != alert.FindingID(findings[0]) || !strings.HasSuffix(rec.ActorDetail, "/worker") {
				t.Errorf("record = %+v, want the finding and the program", rec)
			}

			goLive(cfg)
			if actions := AutoKillProcesses(context.Background(), cfg, findings); len(actions) != 1 || !findings[0].AutoProcessResponseEvaluated {
				t.Fatalf("live actions = %+v", actions)
			}
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				t.Fatal("the live response left the process running")
			}
		})
	}
}

func TestReloadToDryRunStopsPendingKill(t *testing.T) {
	pid, exited := startShell(t)
	cfg := killConfig(t)
	goLive(cfg)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	signal := signalProcess
	t.Cleanup(func() { signalProcess = signal })
	signalProcess = func(ctx context.Context, pid int, sig syscall.Signal, verify func() error) error {
		config.SetActive(&config.Config{})
		return signal(ctx, pid, sig, verify)
	}
	findings := []alert.Finding{{Check: "suspicious_process", Severity: alert.Critical, PID: pid, Timestamp: time.Now()}}
	if actions := AutoKillProcesses(context.Background(), cfg, findings); len(actions) != 0 || findings[0].AutoProcessResponseEvaluated {
		t.Fatalf("actions = %+v, evaluated = %t", actions, findings[0].AutoProcessResponseEvaluated)
	}
	requireRunning(t, exited)
}

// A dry run says what CSM would stop. A process it would refuse, or a kernel
// that cannot pin one, is no answer to that and must not be reported per scan.
func TestDryRunKillRecordsNoRefusal(t *testing.T) {
	for _, why := range []string{"root", "no kernel support", "switch off"} {
		t.Run(why, func(t *testing.T) {
			sink := dryRunSink(t)
			calls := withSimulatedProcessSignal(t)
			proc := &procMock{uid: "1001", exe: "/tmp/evil", uptime: 1000, startTick: 10000}
			withMockOS(t, proc)
			cfg := killConfig(t)
			switch why {
			case "root":
				proc.uid = "0"
			case "no kernel support":
				signalProcess = func(context.Context, int, syscall.Signal, func() error) error { return syscall.ENOSYS }
			case "switch off":
				cfg.AutoResponse.KillProcesses = false
			}
			AutoKillProcesses(context.Background(), cfg, []alert.Finding{{Check: "suspicious_process", PID: 4242, Severity: alert.Critical, Timestamp: time.Now()}})
			if len(sink.records) != 0 || len(calls.signaled) != 0 {
				t.Fatalf("records = %+v, signals = %v", sink.records, calls.signaled)
			}
		})
	}
}

// A preview is no stop, so it must not count toward the respawn limit that
// queues an account scan.
func TestDryRunDetachedShellCountsNoRespawn(t *testing.T) {
	withRespawnMemory(t)
	calls := withSimulatedProcessSignal(t)
	sink := dryRunSink(t)
	cfg := killConfig(t)
	for pid := 4001; pid < 4006; pid++ {
		withWebProcTable(t, map[int]fakeProc{pid: {ppid: 1, uid: "1001", exe: bashPath}}, map[int][]string{pid: {socketFD(5001)}})
		findings := CheckDetachedWebProcesses(context.Background(), cfg, nil)
		if len(findings) != 1 {
			t.Fatalf("setup: findings = %+v", findings)
		}
		if actions := AutoKillProcesses(context.Background(), cfg, findings); len(actions) != 0 {
			t.Fatalf("actions = %+v", actions)
		}
	}
	if len(calls.signaled) != 0 || len(sink.records) != 5 {
		t.Fatalf("signals = %v, records = %+v", calls.signaled, sink.records)
	}
	if len(detachedRespawns.owners) != 0 {
		t.Fatalf("previews counted as stops: %+v", detachedRespawns.owners)
	}
}

type databaseDryRun struct {
	writes, drops, previews int
}

// databaseHost is a site whose option holds an attacker script and whose
// sessions include a public address.
func databaseHost(t *testing.T) (*config.Config, *databaseDryRun) {
	t.Helper()
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": databaseCoverageConfig("site"),
	}, nil)
	seen := &databaseDryRun{}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		switch {
		case strings.Contains(query, "SELECT option_value"):
			return []string{`<script src="http://192.0.2.1/payload.js"></script>`}, nil
		case strings.Contains(query, "SELECT meta_value FROM wp_usermeta"):
			return []string{`a:1:{s:2:"ip";s:10:"192.0.2.10";}`}, nil
		case strings.Contains(query, "SELECT user_id, meta_value"):
			return []string{"1\t" + `a:1:{s:2:"ip";s:10:"192.0.2.10";}`}, nil
		case !strings.HasPrefix(query, "SELECT "):
			seen.writes++
		}
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	withOptionExec(t, func(string, []any) (int64, error) { seen.writes++; return 1, nil })
	drop := dbDropObjectFn
	t.Cleanup(func() { dbDropObjectFn = drop })
	dbDropObjectFn = func(_, _, _, _ string, preview bool, _ *dbWritePolicy) DBCleanResult {
		if preview {
			seen.previews++
		} else {
			seen.drops++
		}
		return DBCleanResult{Success: true}
	}
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanDatabase = true, true
	return cfg, seen
}

func databaseFindings() map[string]alert.Finding {
	return map[string]alert.Finding{
		"option":  {Check: "db_options_injection", Severity: alert.High, Message: "database compromise", Details: "Database: site\nOption: injected_option"},
		"siteurl": {Check: "db_siteurl_hijack", Severity: alert.High, Message: "database compromise", Details: "Database: site\nsiteurl = " + sharedDatabaseScript},
		"object":  maliciousObjectFinding(),
	}
}

func TestDryRunDatabase(t *testing.T) {
	wantRecords := map[string]int{"option": 2, "siteurl": 1, "object": 1}
	for name, f := range databaseFindings() {
		for setting, value := range heldSettings {
			t.Run(name+"/"+setting, func(t *testing.T) {
				cfg, seen := databaseHost(t)
				cfg.AutoResponse.DryRun = value
				sink := dryRunSink(t)
				actions := AutoRespondDBMalware(cfg, []alert.Finding{f})
				if seen.writes != 0 || seen.drops != 0 {
					t.Fatalf("dry run wrote to the database: %+v", *seen)
				}
				// The session addresses are a report, not an action.
				notices := 1
				if name == "object" {
					notices = 0
				}
				if len(actions) != notices || notices == 1 && !strings.Contains(actions[0].Details, "192.0.2.10") {
					t.Fatalf("actions = %+v, want %d session notices", actions, notices)
				}
				if len(sink.records) != wantRecords[name] {
					t.Fatalf("records = %+v, want %d", sink.records, wantRecords[name])
				}
				for _, rec := range sink.records {
					if strings.Contains(rec.Reason, "payload.js") {
						t.Error("database preview copied an untrusted script URL into the action log")
					}
					if rec.Op != "respond.database_cleanup" || rec.Result != actionlog.DryRun || rec.Target == "" || rec.Reason == "" || rec.FindingID != alert.FindingID(f) {
						t.Errorf("record = %+v", rec)
					}
				}

				goLive(cfg)
				AutoRespondDBMalware(cfg, []alert.Finding{f})
				if seen.writes+seen.drops == 0 {
					t.Error("the live response changed nothing")
				}
				if len(sink.records) != wantRecords[name] {
					t.Errorf("live run added a preview: %+v", sink.records)
				}
			})
		}
	}
}

func TestDryRunDatabaseMutedFindingHasNoPreview(t *testing.T) {
	for name, f := range databaseFindings() {
		for _, muted := range []string{"by the caller", "by the current rules"} {
			t.Run(name+"/"+muted, func(t *testing.T) {
				cfg, seen := databaseHost(t)
				if muted == "by the current rules" {
					if err := storeForConfig(t, cfg).SaveSuppressions([]state.SuppressionRule{{Check: f.Check}}); err != nil {
						t.Fatal(err)
					}
				}
				sink := dryRunSink(t)
				AutoRespondDBMalwareWithPolicy(cfg, []alert.Finding{f}, func(alert.Finding) bool { return muted != "by the caller" })
				if len(sink.records) != 0 || *seen != (databaseDryRun{}) {
					t.Fatalf("records = %+v, calls = %+v", sink.records, *seen)
				}
			})
		}
	}
}

// The value the live cleaner would refuse gets no clean preview.
func TestDryRunDatabaseSkipsRefusedOption(t *testing.T) {
	cfg, seen := databaseHost(t)
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "SELECT option_value") {
			return []string{`a:1:{i:0;s:51:"<script src="http://192.0.2.1/payload.js"></script>";}`}, nil
		}
		return nil, nil
	})
	sink := dryRunSink(t)
	AutoRespondDBMalware(cfg, []alert.Finding{databaseFindings()["option"]})
	if len(sink.records) != 0 || seen.writes != 0 {
		t.Fatalf("records = %+v, writes = %d", sink.records, seen.writes)
	}
}

func TestReloadToDryRunStopsDatabaseWrites(t *testing.T) {
	for name, f := range databaseFindings() {
		t.Run(name, func(t *testing.T) {
			cfg, seen := databaseHost(t)
			goLive(cfg)
			prev := config.Active()
			t.Cleanup(func() { config.SetActive(prev) })
			// The reload lands after the response was planned as live.
			AutoRespondDBMalwareWithPolicy(cfg, []alert.Finding{f}, func(alert.Finding) bool {
				config.SetActive(&config.Config{})
				return true
			})
			if seen.writes != 0 || seen.drops != 0 {
				t.Fatalf("writes after the reload: %+v", *seen)
			}
			policy := &dbWritePolicy{cfg: cfg, finding: f}
			if policy.mayWrite() || policy.paused != nil {
				t.Errorf("a write is still allowed, or reports a pause: %+v", policy)
			}
			var manual *dbWritePolicy
			if !manual.mayWrite() {
				t.Error("dry run holds a manual database command")
			}
		})
	}
}

func TestDatabasePreviewStaysReadOnlyDuringQuery(t *testing.T) {
	cfg, seen := databaseHost(t)
	goLive(cfg)
	dryRunSink(t)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(&config.Config{})
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if strings.Contains(query, "SELECT option_value") {
			config.SetActive(cfg)
			return []string{`<script src="http://192.0.2.1/payload.js"></script>`}, nil
		}
		if !strings.HasPrefix(query, "SELECT ") {
			seen.writes++
		}
		return nil, nil
	})
	batch := []alert.Finding{databaseFindings()["option"]}
	TrackResponsePreviews(cfg, batch)
	AutoRespondDBMalware(cfg, batch)
	if seen.writes != 0 || !batch[0].AutoResponsePreviewed.Load() {
		t.Fatalf("preview made %d writes, pending = %t", seen.writes, batch[0].AutoResponsePreviewed.Load())
	}
	TrackResponsePreviews(cfg, batch)
	AutoRespondDBMalware(cfg, batch)
	if seen.writes == 0 {
		t.Fatal("the next live response did not clean the option")
	}
}

// The finding is no longer new once the reload has stopped its response, so it
// needs the same second turn as one that was only previewed.
func TestDatabaseResponseStoppedByReloadIsKeptForLater(t *testing.T) {
	cfg, _ := databaseHost(t)
	goLive(cfg)
	dryRunSink(t)
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	writes := 0
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		switch {
		case strings.Contains(query, "SELECT option_value"):
			return []string{`<script src="http://192.0.2.1/payload.js"></script>`}, nil
		case strings.Contains(query, "SELECT user_id, meta_value"):
			// The live response is about to end this session.
			config.SetActive(&config.Config{})
			return []string{"1\t" + `a:1:{s:2:"ip";s:10:"192.0.2.10";}`}, nil
		case !strings.HasPrefix(query, "SELECT "):
			writes++
		}
		return nil, nil
	})
	withOptionExec(t, func(string, []any) (int64, error) { writes++; return 1, nil })
	st := storeForConfig(t, cfg)
	batch := []alert.Finding{databaseFindings()["option"]}
	TrackResponsePreviews(cfg, batch)
	AutoRespondDBMalware(cfg, batch)
	if writes != 0 {
		t.Fatalf("%d writes after the reload", writes)
	}
	config.SetActive(nil)
	st.Update(batch)
	TrackResponsePreviews(cfg, batch)
	if got := TakePreviewedResponses(cfg, st, batch, nil); len(got) != 1 {
		t.Fatalf("kept %+v for the next live run, want the finding", got)
	}
}

// Asking for budget can raise a notice and rewrites the state, so dry run must
// stop before that and not only before the change.
func TestDryRunAsksForNoFileBudget(t *testing.T) {
	cfg, homes := fileResponseFixture(t, "")
	f := responseFile(t, homes, "alice", "source.bin", []byte("test evidence"))
	dir, err := os.Lstat(filepath.Dir(f.FilePath))
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Lstat(f.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	attempt := func(info os.FileInfo) (*alert.Finding, error) {
		return runFileResponseAttempt(cfg, quarantineResponseBucket, f.FilePath, info, "alice", false, func() error {
			return errors.New("applied")
		})
	}
	cfg.AutoResponse.DryRun = nil
	before := treeState(t, cfg.StatePath)
	for _, info := range []os.FileInfo{dir, file} {
		if notice, err := attempt(info); notice != nil || !errors.Is(err, errFileResponseSuppressed) {
			t.Errorf("notice = %+v, err = %v", notice, err)
		}
	}
	if after := treeState(t, cfg.StatePath); !maps.Equal(before, after) {
		t.Errorf("dry run wrote state: %v, was %v", after, before)
	}
	goLive(cfg)
	if notice, _ := attempt(dir); notice == nil {
		t.Error("a live response to a directory raised no notice")
	}
}
