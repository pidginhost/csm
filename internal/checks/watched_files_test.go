package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/auditd"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// poll runs the polling watcher and returns what it delivered.
func (h *trackedHost) poll() []alert.Finding {
	var delivered []alert.Finding
	PollSensitiveFiles(h.cfg, h.st, func(f alert.Finding) bool {
		delivered = append(delivered, f)
		return true
	})
	return delivered
}

// runScan runs one check the way the daemon does.
func (h *trackedHost) runScan(tc twiceJudged) []alert.Finding {
	findings, _ := runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{tc.runner, tc.check}}, "test", false)
	return findings
}

type twiceJudged struct {
	name, path, first, second string
	runner                    string
	check                     CheckFunc
	finding                   string
}

func twiceJudgedFiles() []twiceJudged {
	return []twiceJudged{
		{"cron.d", "/etc/cron.d/job", "1 1 * * 1 root /usr/bin/a\n", "1 1 * * 1 root /usr/bin/b\n", "crontabs", CheckCrontabs, "crond_change"},
		{"root crontab", cronSpoolDir() + "/root", "1 1 * * 1 /usr/bin/a\n", "1 1 * * 1 /usr/bin/b\n", "crontabs", CheckCrontabs, "crontab_change"},
		{"root password", "/etc/shadow", "root:a:1\nbob:b:1\n", "root:c:1\nbob:b:1\n", "shadow_changes", CheckShadowChanges, "root_password_change"},
		{"account password", "/etc/shadow", "root:a:1\nbob:b:1\n", "root:a:1\nbob:c:1\n", "shadow_changes", CheckShadowChanges, "shadow_change"},
		{"sshd settings", "/etc/ssh/sshd_config", "Port 22\n", "Port 23\n", "sshd_config", CheckSSHDConfig, "sshd_config_change"},
		{"sshd drop-in", "/etc/ssh/sshd_config.d/a.conf", "Port 22\n", "Port 23\n", "sshd_config", CheckSSHDConfig, "sshd_config_change"},
	}
}

// changedHost has both detectors' references for the first content of a file
// that now holds the second.
func changedHost(t *testing.T, tc twiceJudged) *trackedHost {
	t.Helper()
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	if tc.name == "sshd drop-in" {
		h.write("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
	}
	h.write(tc.path, tc.first)
	if got := append(h.runScan(tc), h.poll()...); len(got) != 0 {
		t.Fatalf("first run reported: %+v", got)
	}
	h.write(tc.path, tc.second)
	return h
}

func requireOne(t *testing.T, got []alert.Finding, check string) alert.Finding {
	t.Helper()
	if len(got) != 1 || got[0].Check != check {
		t.Fatalf("got %d findings, want one %s: %+v", len(got), check, got)
	}
	return got[0]
}

func TestOneChangeRaisesOneFinding(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		t.Run(tc.name+"/watcher first", func(t *testing.T) {
			h := changedHost(t, tc)
			f := requireOne(t, append(h.poll(), h.runScan(tc)...), tc.finding)
			if f.FilePath != tc.path || !strings.Contains(f.Details, hashBytes([]byte(tc.second))) {
				t.Errorf("finding lost the watcher's evidence: %+v", f)
			}
			if again := append(h.poll(), h.runScan(tc)...); len(again) != 0 {
				t.Errorf("unchanged file reported: %+v", again)
			}
		})
		t.Run(tc.name+"/scheduled check first", func(t *testing.T) {
			h := changedHost(t, tc)
			requireOne(t, append(h.runScan(tc), h.poll()...), tc.finding)
			if again := append(h.runScan(tc), h.poll()...); len(again) != 0 {
				t.Errorf("unchanged file reported: %+v", again)
			}
			// Back to the first content and forward again: each is a change,
			// although the last one repeats a content already reported.
			for _, content := range []string{tc.first, tc.second} {
				h.write(tc.path, content)
				if got := append(h.poll(), h.runScan(tc)...); len(got) != 1 {
					t.Errorf("later change raised %d findings: %+v", len(got), got)
				}
			}
		})
	}
}

// Muting one name must leave the change visible under the other, whichever
// detector sees it first.
func TestMutedNameLeavesTheChangeToTheOther(t *testing.T) {
	const generic = "sensitive_file_modified"
	mutes := map[string]func(h *trackedHost, tc twiceJudged){
		"suppressed": func(h *trackedHost, tc twiceJudged) {
			var rules []state.SuppressionRule
			for _, name := range append([]string{tc.finding}, runnerFindingNames[tc.runner]...) {
				rules = append(rules, state.SuppressionRule{ID: name, Check: name})
			}
			if err := h.st.SaveSuppressions(rules); err != nil {
				h.t.Fatal(err)
			}
		},
		"email muted": func(h *trackedHost, tc twiceJudged) {
			h.cfg.Alerts.Email.DisabledChecks = append([]string{tc.finding}, runnerFindingNames[tc.runner]...)
		},
		"check disabled": func(h *trackedHost, tc twiceJudged) { h.cfg.DisabledChecks = []string{tc.runner} },
	}
	for name, mute := range mutes {
		for _, tc := range twiceJudgedFiles() {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				h := changedHost(t, tc)
				mute(h, tc)
				requireOne(t, h.poll(), generic)

				h = changedHost(t, tc)
				mute(h, tc)
				h.runScan(tc)
				requireOne(t, h.poll(), generic)
			})
		}
	}
	for _, tc := range twiceJudgedFiles() {
		t.Run("watcher name suppressed/"+tc.name, func(t *testing.T) {
			h := changedHost(t, tc)
			if err := h.st.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: generic}}); err != nil {
				t.Fatal(err)
			}
			requireOne(t, append(h.poll(), h.runScan(tc)...), tc.finding)
		})
	}
}

func TestPathSuppressionCoversTheSurvivingName(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		h := changedHost(t, tc)
		f := requireOne(t, h.poll(), tc.finding)
		if !h.st.IsSuppressed(f, []state.SuppressionRule{{Check: f.Check, PathPattern: tc.path}}) {
			t.Errorf("%s: a rule for the path does not match %+v", tc.name, f)
		}
	}
}

func TestUndeliveredWatchedChangeIsOfferedAgain(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		t.Run(tc.name, func(t *testing.T) {
			h := changedHost(t, tc)
			PollSensitiveFiles(h.cfg, h.st, func(alert.Finding) bool { return false })
			requireOne(t, h.runScan(tc), tc.finding)
		})
	}
}

func TestDryRunDoesNotSilenceTheWatcher(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		t.Run(tc.name, func(t *testing.T) {
			h := changedHost(t, tc)
			runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{tc.runner, tc.check}}, "test", true)
			if got := h.poll(); len(got) != 1 {
				t.Fatalf("got %d findings after a dry run: %+v", len(got), got)
			}
		})
	}
}

// The watcher stays silent for a change a running scan already found. If that
// scan is lost, the withheld finding must still reach the operator.
func TestLostScanReturnsWithheldFindings(t *testing.T) {
	const generic = "sensitive_file_modified"
	tc := twiceJudgedFiles()[0]
	run := func(t *testing.T, after func(h *trackedHost, cancel context.CancelFunc)) (*trackedHost, []alert.Finding) {
		h := changedHost(t, tc)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		check := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
			findings := tc.check(ctx, cfg, st)
			after(h, cancel)
			return findings
		}
		findings, _ := runParallelWithContext(ctx, h.cfg, h.st, []namedCheck{{tc.runner, check}}, "test", false)
		if len(openClaims) != 0 {
			t.Fatalf("scan left %d claims open", len(openClaims))
		}
		return h, findings
	}
	silent := func(h *trackedHost) {
		if got := h.poll(); len(got) != 0 {
			h.t.Errorf("watcher reported a change the scan holds: %+v", got)
		}
	}
	t.Run("panic after the watcher looked", func(t *testing.T) {
		_, got := run(t, func(h *trackedHost, _ context.CancelFunc) { silent(h); panic("test") })
		if !slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Check == generic }) {
			t.Fatalf("withheld finding lost: %+v", got)
		}
	})
	t.Run("panic before the watcher looked", func(t *testing.T) {
		h, _ := run(t, func(*trackedHost, context.CancelFunc) { panic("test") })
		requireOne(t, h.poll(), generic)
	})
	t.Run("interrupted after the watcher looked", func(t *testing.T) {
		h, got := run(t, func(h *trackedHost, cancel context.CancelFunc) { silent(h); cancel() })
		if len(got) != 0 {
			t.Fatalf("interrupted scan returned %+v", got)
		}
		parked, err := h.st.TakePendingFindings()
		if err != nil {
			t.Fatal(err)
		}
		requireOne(t, parked, generic)
	})
	t.Run("interrupted before the watcher looked", func(t *testing.T) {
		h, _ := run(t, func(_ *trackedHost, cancel context.CancelFunc) { cancel() })
		parked, err := h.st.TakePendingFindings()
		if err != nil {
			t.Fatal(err)
		}
		requireOne(t, parked, tc.finding)
		silent(h)
	})
	t.Run("completed", func(t *testing.T) {
		h, got := run(t, func(h *trackedHost, _ context.CancelFunc) { silent(h) })
		requireOne(t, got, tc.finding)
		silent(h)
	})
}

// The file can change again between the watcher's look and the check's. What
// explains the first content must not lower or hide the second.
func TestEvidenceForOneContentDoesNotCoverTheNext(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	seen, _ := EvaluateSensitiveFileWrite(tc.path, 0, 1, "dpkg")
	seen.Severity = alert.Warning
	h.write(tc.path, "* * * * * root /usr/bin/planted\n")
	var delivered []alert.Finding
	ReportWatchedChange(h.cfg, h.st, seen, hashBytes([]byte(tc.second)), func(f alert.Finding) bool {
		delivered = append(delivered, f)
		return true
	})
	requireOne(t, delivered, "sensitive_file_modified")
	if f := requireOne(t, append(h.poll(), h.runScan(tc)...), tc.finding); f.Severity != alert.High {
		t.Errorf("newer content reported as %v", f.Severity)
	}
}

// A scheduled check that saw a reason to report less must not silence a watcher
// that did not.
func TestLowerScheduledReportDoesNotSilenceTheWatcher(t *testing.T) {
	tc := twiceJudgedFiles()[3]
	for name, duringScan := range map[string]bool{"after the scan": false, "during the scan": true} {
		t.Run(name, func(t *testing.T) {
			h := changedHost(t, tc)
			h.cfg.Suppressions.UPCPWindowStart, h.cfg.Suppressions.UPCPWindowEnd = "00:00", "23:59"
			var watched []alert.Finding
			check := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
				findings := tc.check(ctx, cfg, st)
				if duringScan {
					watched = h.poll()
				}
				return findings
			}
			scanned, _ := runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{tc.runner, check}}, "test", false)
			if !duringScan {
				watched = h.poll()
			}
			if f := requireOne(t, scanned, tc.finding); f.Severity != alert.Warning {
				t.Fatalf("scheduled severity = %v", f.Severity)
			}
			if f := requireOne(t, watched, "sensitive_file_modified"); f.Severity != alert.High {
				t.Errorf("watcher severity = %v", f.Severity)
			}
		})
	}
}

// A writer other than root is news even after the scheduled report.
func TestCriticalWriterIsNotSilenced(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	h.runScan(tc)
	f, _ := EvaluateSensitiveFileWrite(tc.path, 1001, 1, "sh")
	delivered := 0
	ReportWatchedChange(h.cfg, h.st, f, hashBytes([]byte(tc.second)), func(got alert.Finding) bool {
		delivered++
		if got.Severity != alert.Critical {
			t.Errorf("severity = %v", got.Severity)
		}
		return true
	})
	if delivered != 1 {
		t.Fatalf("delivered %d findings", delivered)
	}
}

func TestShadowReportsTheRootPasswordFirst(t *testing.T) {
	h := newTrackedHost(t)
	users := func(hash string) string {
		return "root:" + hash + ":1\na:" + hash + ":1\nb:" + hash + ":1\nc:" + hash + ":1\nd:" + hash + ":1\ne:" + hash + ":1\n"
	}
	h.write("/etc/shadow", users("x"))
	h.scan(CheckShadowChanges)
	h.write("/etc/shadow", users("y"))
	f := requireOne(t, h.scan(CheckShadowChanges), "root_password_change")
	for _, user := range []string{"root", "a", "e"} {
		if !strings.Contains(f.Details, user) {
			t.Errorf("details do not name %s: %s", user, f.Details)
		}
	}
	h.cfg.Alerts.Email.DisabledChecks = []string{"root_password_change"}
	h.write("/etc/shadow", users("z"))
	requireOne(t, h.scan(CheckShadowChanges), "bulk_password_change")
}

func TestSSHDReportsBothSettingsInOneFinding(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/etc/ssh/sshd_config", "PasswordAuthentication no\nPermitRootLogin no\n")
	h.scan(CheckSSHDConfig)
	h.write("/etc/ssh/sshd_config", "PasswordAuthentication yes\nPermitRootLogin yes\n")
	f := requireOne(t, h.scan(CheckSSHDConfig), "sshd_config_change")
	if f.Severity != alert.Critical || !strings.Contains(f.Message, "PasswordAuthentication") || !strings.Contains(f.Message, "PermitRootLogin") {
		t.Fatalf("finding = %+v", f)
	}
}

// With one finding per change, a dismissed or recently sent alert must not
// hide the next change of the same file.
func TestDismissedChangeDoesNotHideTheNext(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		t.Run(tc.name, func(t *testing.T) {
			h := changedHost(t, tc)
			f := requireOne(t, h.runScan(tc), tc.finding)
			h.st.Update([]alert.Finding{f})
			h.st.DismissFinding(f.Key())
			h.write(tc.path, strings.Replace(tc.second, "\n", " \n#\n", 1)+"new:x:1\n")
			next := h.runScan(tc)
			if got := h.st.FilterNew(next); len(next) != 1 || len(got) != 1 {
				t.Fatalf("next change: found %+v, alerted %+v", next, got)
			}
		})
	}
}

// State an older release stored has no record of reported files.
func TestStoredReferencesOfOlderReleasesStillCompare(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	h.st.SetRaw("_crond:job", hashBytes([]byte("old\n")))
	h.st.SetRaw("_crond:_baseline_complete", "1")
	h.st.SetRaw("_crontab_root_hash", hashBytes([]byte("old\n")))
	h.st.SetRaw(sensitiveFileBaselineKey, "1")
	h.st.SetRaw("_sensitive_file_hash:/etc/cron.d/job", hashBytes([]byte("old\n")))
	h.write("/etc/cron.d/job", "new\n")
	h.write(cronSpoolDir()+"/root", "new\n")
	got := h.scan(CheckCrontabs)
	if len(got) != 2 || got[0].Check != "crontab_change" || got[1].Check != "crond_change" {
		t.Fatalf("findings = %+v", got)
	}
}

func TestOtherSpoolLayoutIsNotComparedWithRootCrontab(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	h := newTrackedHost(t)
	other := "/var/spool/cron/crontabs/root"
	if cronSpoolDir() == filepath.Dir(other) {
		other = "/var/spool/cron/root"
	}
	h.write(cronSpoolDir()+"/root", "# a\n")
	h.write(other, "# b\n")
	h.scan(CheckCrontabs)
	h.poll()
	h.write(other, "# c\n")
	requireOne(t, h.poll(), "sensitive_file_modified")
	if got := h.scan(CheckCrontabs); len(got) != 0 {
		t.Fatalf("root crontab reported without a change: %+v", got)
	}
}

func TestWatchedFilesAreCompletelyDescribed(t *testing.T) {
	runners := map[string]bool{"integrity": true}
	for _, c := range checksForTier(TierAll) {
		runners[c.name] = true
	}
	seen := map[string]bool{}
	for _, w := range watchedFiles {
		if w.kind == "" || w.scoring < scoreWriter || w.scoring > scoreContent {
			t.Errorf("%s: kind %q, scoring %d", w.path, w.kind, w.scoring)
		}
		if !w.watch && w.runner == "" {
			t.Errorf("%s: nothing reads it", w.path)
		}
		if w.runner != "" && !runners[w.runner] {
			t.Errorf("%s: unknown scheduled check %q", w.path, w.runner)
		}
		if w.judge != nil && w.runner == "" {
			t.Errorf("%s: judged by no scheduled check", w.path)
		}
		if seen[w.path] {
			t.Errorf("%s: listed twice", w.path)
		}
		seen[w.path] = true
	}
	for _, path := range sensitiveWatchset {
		if classifySensitive(path) == "" {
			t.Errorf("%s: watched without a kind", path)
		}
	}
}

// The live and the polling watcher lost no path when the table replaced their
// own list.
func TestWatchersCoverEverySensitivePath(t *testing.T) {
	want := map[string]string{
		"/etc/shadow": "auth", "/etc/gshadow": "auth", "/etc/passwd": "auth", "/etc/group": "auth",
		"/etc/sudoers": "sudo", "/etc/sudoers.d/*": "sudo",
		"/etc/ssh/sshd_config": "sshd", "/etc/ssh/sshd_config.d/*": "sshd",
		"/etc/cron.d/*": "cron", "/etc/cron.hourly/*": "cron", "/etc/cron.daily/*": "cron",
		"/etc/cron.weekly/*": "cron", "/etc/cron.monthly/*": "cron",
		"/var/spool/cron/*": "cron", "/var/spool/cron/crontabs/*": "cron",
	}
	for path, kind := range want {
		if !slices.Contains(sensitiveWatchset, path) || classifySensitive(path) != kind {
			t.Errorf("%s: watched = %v, kind = %q, want %q", path, slices.Contains(sensitiveWatchset, path), classifySensitive(path), kind)
		}
	}
}

// auditWatches returns the key of every file or directory the rules name.
func auditWatches(rules string) map[string]string {
	watches := map[string]string{}
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		var paths []string
		key := ""
		for i, field := range fields {
			switch {
			case field == "-w" && i+1 < len(fields):
				paths = append(paths, fields[i+1])
			case field == "-k" && i+1 < len(fields):
				key = fields[i+1]
			case strings.HasPrefix(field, "path="):
				paths = append(paths, strings.TrimPrefix(field, "path="))
			case strings.HasPrefix(field, "dir="):
				paths = append(paths, strings.TrimSuffix(strings.TrimPrefix(field, "dir="), "/")+"/")
			}
		}
		for _, path := range paths {
			watches[path] = key
		}
	}
	return watches
}

func untrackedAuditWatches(rules string) []string {
	var missing []string
	for path, key := range auditWatches(rules) {
		if tracked, ok := auditRuleKeys[path]; !ok || tracked != key {
			missing = append(missing, path)
		}
	}
	slices.Sort(missing)
	return missing
}

func TestEveryAuditedPathIsInTheTable(t *testing.T) {
	packaged, err := os.ReadFile(filepath.Join(repoRootFromSource(t), "build", "packaging", "csm.audit.rules"))
	if err != nil {
		t.Fatal(err)
	}
	for name, rules := range map[string]string{"deployed": auditd.Rules(), "packaged": string(packaged)} {
		if len(auditWatches(rules)) == 0 {
			t.Errorf("%s: no watches found", name)
		}
		if missing := untrackedAuditWatches(rules); len(missing) != 0 {
			t.Errorf("%s audit rules watch paths missing from watchedFiles: %v", name, missing)
		}
	}
	deployed := auditWatches(auditd.Rules())
	for path, key := range auditRuleKeys {
		if deployed[path] != key {
			t.Errorf("%s: the table names audit key %s, the rules have %q", path, key, deployed[path])
		}
	}
}

func TestUntrackedAuditWatchIsFound(t *testing.T) {
	rules := "# -w /etc/comment -p wa -k x\n-w /etc/shadow -p wa -k csm_shadow_change\n-w /etc/shells -p wa -k csm_x\n" +
		"-w /etc/passwd -p wa -k csm_wrong\n-a always,exit -F path=/etc/fstab -F perm=wa -k csm_x\n-a always,exit -F dir=/etc/pam.d -F perm=wa -k csm_x\n"
	want := []string{"/etc/fstab", "/etc/pam.d/", "/etc/passwd", "/etc/shells"}
	if got := untrackedAuditWatches(rules); !slices.Equal(got, want) {
		t.Fatalf("missing = %v, want %v", got, want)
	}
}

// Another check in the same scan can be the one that is interrupted.
func TestScanInterruptedAfterTheCheckParksWithheldFindings(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	findings := make(chan []alert.Finding, 1)
	go func() {
		got, _ := runParallelWithContext(ctx, h.cfg, h.st, []namedCheck{
			{tc.runner, tc.check},
			{"uid0_accounts", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding { <-ctx.Done(); return nil }},
		}, "test", false)
		findings <- got
	}()
	open := func() int {
		watchedFileMu.Lock()
		defer watchedFileMu.Unlock()
		return len(openClaims)
	}
	for deadline := time.Now().Add(10 * time.Second); open() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the scan claimed no change")
		}
	}
	if got := h.poll(); len(got) != 0 {
		t.Fatalf("watcher reported a change the scan holds: %+v", got)
	}
	// Let the first check return, so that only the scan is interrupted.
	time.Sleep(100 * time.Millisecond)
	cancel()
	if got := <-findings; len(got) != 0 || open() != 0 {
		t.Fatalf("interrupted scan returned %+v, %d claims open", got, open())
	}
	parked, err := h.st.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	requireOne(t, parked, "sensitive_file_modified")
}

func TestWatchedChangeNamesItsAuditedWriter(t *testing.T) {
	disableSensitiveProvenanceForTest(t)
	m := mockAuditLog(t, auditFixture(t), auditFixtureEnd)
	data := []byte("root:b:1\n")
	m.readFile = func(string) ([]byte, error) { return data, nil }
	st := newCrontabTestStore(t)
	st.SetRaw("_shadow_mtime", `"2020-01-01T00:00:00Z"`)
	st.SetRaw("_shadow_hash", "earlier")
	st.SetRaw("_shadow_user:root", "earlier")
	f := alert.Finding{Check: "sensitive_file_modified", Severity: alert.High, FilePath: shadowPath, Timestamp: auditFixtureEnd}
	var got []alert.Finding
	ReportWatchedChange(&config.Config{}, st, f, hashBytes(data), func(f alert.Finding) bool { got = append(got, f); return true })
	if one := requireOne(t, got, "root_password_change"); !strings.Contains(one.Context, auditWritersPrefix) {
		t.Fatalf("finding names no writer: %+v", one)
	}
}

// A file too large to read is reported on every scan. The watcher's report has
// to be the same alert.
func TestOversizedFileIsOneAlert(t *testing.T) {
	h := newTrackedHost(t)
	h.write("/etc/cron.d/job", "")
	osFS.(*mockOS).readFile = func(string) ([]byte, error) { return nil, errAccountFileTooLarge }
	scanned := requireOne(t, h.scan(CheckCrontabs), "crond_change")
	seen, _ := OversizedFileFinding("sensitive_file_modified", "/etc/cron.d/job", errAccountFileTooLarge)
	seen.Timestamp = time.Now()
	ReportWatchedChange(h.cfg, h.st, seen, "", func(f alert.Finding) bool {
		if f.Key() != scanned.Key() || f.Timestamp.IsZero() {
			t.Errorf("watcher reported %+v, scan %+v", f, scanned)
		}
		return true
	})
}
