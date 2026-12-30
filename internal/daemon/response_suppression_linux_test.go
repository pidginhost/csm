//go:build linux

package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// breakSuppressions leaves rules nobody can read in the daemon's store.
func breakSuppressions(t *testing.T, d *Daemon) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.store.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSuppressionDuringAuthBackendOutage(t *testing.T) {
	const check = "mail_auth_backend_degraded"
	for _, mode := range []string{"muted", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			// Service recovery has its own switch, even with auto-response off.
			cfg := &config.Config{StatePath: t.TempDir()}
			cfg.AutoResponse.MailAuthRecovery.RestartEnabled = true
			cfg.AutoResponse.MailAuthRecovery.DownGrace = "1m"
			cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour = 1
			d := suppressionTestDaemon(t, cfg, nil)
			now := time.Now()
			restarts := 0
			d.authBackend.now = func() time.Time { return now }
			d.authBackend.probe = func() bool { return false }
			d.authBackend.restart = func() error { restarts++; return nil }
			probe := func() []alert.Finding {
				t.Helper()
				if !d.emitAuthBackendFindings() || !d.authBackend.Degraded() {
					t.Fatal("outage tracking stopped")
				}
				return drainAlertCh(d)
			}
			if got := probe(); len(got) != 1 || got[0].Check != check {
				t.Fatalf("initial outage findings = %+v", got)
			}
			wantPause := 0
			if mode == "unreadable" {
				breakSuppressions(t, d)
				wantPause = 1
			} else if err := d.store.SaveSuppressions(checkWideSuppression(check)); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Minute)
			got := probe()
			now = now.Add(mailAuthProbeInterval)
			got = append(got, probe()...)
			if restarts != 0 || len(got) != wantPause || countCheck(got, "auto_response_paused") != wantPause {
				t.Fatalf("while paused: restarts = %d, findings = %+v", restarts, got)
			}
			if err := d.store.SaveSuppressions(checkWideSuppression("auto_response")); err != nil {
				t.Fatal(err)
			}
			now = now.Add(mailAuthProbeInterval)
			if got := probe(); restarts != 1 || len(got) != 1 || got[0].Check != "auto_response" {
				t.Fatalf("after repair: restarts = %d, findings = %+v", restarts, got)
			}
		})
	}
}

// With unreadable rules any finding could be suppressed. The daemon still
// reports and blocks addresses, but leaves files, processes and databases.
func TestUnreadableRulesPauseHostActions(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		for _, unreadable := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/readable", true: "/unreadable"}[unreadable], func(t *testing.T) {
				cfg, blocker, rec := suppressionResponseSetup(t)
				cfg.AutoResponse.KillProcesses = true
				sink := captureActionRecords(t)
				shield := stubAutoNeutralizeShieldOverrides(t)
				previousDB, previousFix, previousClean := autoRespondDBMalware, autoFixPermissions, autoCleanHtaccess
				t.Cleanup(func() {
					autoRespondDBMalware, autoFixPermissions, autoCleanHtaccess = previousDB, previousFix, previousClean
				})
				permissions, cleaned := 0, 0
				autoFixPermissions = func(_ *config.Config, fs []alert.Finding) ([]alert.Finding, []string) {
					permissions += len(findingsOf(fs, "world_writable_php"))
					return nil, nil
				}
				autoCleanHtaccess = func(_ *config.Config, fs []alert.Finding, can func(alert.Finding) bool) []alert.Finding {
					for _, f := range findingsOf(fs, "htaccess_security_disabled") {
						if can(f) {
							cleaned++
						}
					}
					return nil
				}
				observed, edits := 0, 0
				autoRespondDBMalware = func(_ *config.Config, fs []alert.Finding, can func(alert.Finding) bool) []alert.Finding {
					for _, f := range fs {
						if f.Check == "db_siteurl_hijack" {
							observed++
							if can(f) {
								edits++
							}
						}
					}
					return nil
				}
				d := suppressionTestDaemon(t, cfg, nil)
				ctx, cancel := context.WithCancel(context.Background())
				cancel() // no kernel signal; an attempt is still recorded
				d.scanCtx = ctx
				if unreadable {
					breakSuppressions(t, d)
				}
				now := time.Now()
				batch := []alert.Finding{
					smtpBruteForceFinding("192.0.2.61"),
					{Check: "suspicious_process", Severity: alert.Critical, PID: 4242, Timestamp: now},
					{Check: "world_writable_php", Severity: alert.High, FilePath: "/home/alice/public_html/x.php", Timestamp: now},
					{Check: "htaccess_security_disabled", Severity: alert.High, FilePath: "/home/alice/public_html/.htaccess", Timestamp: now},
					{Check: "db_siteurl_hijack", Severity: alert.Critical, Details: suppressedDetailsMarker, Timestamp: now},
					shieldOverrideFinding(),
				}

				runSuppressionBatch(t, d, path, batch)

				killed := slices.ContainsFunc(sink.records, func(r actionlog.Record) bool { return r.Op == "respond.kill_process" })
				if killed == unreadable || (permissions != 0) == unreadable || (len(*shield) != 0) == unreadable {
					t.Errorf("kill = %t, permissions = %d, shield = %d; want all acted = %t", killed, permissions, len(*shield), !unreadable)
				}
				if path == "dispatch" && ((cleaned != 0) == unreadable || observed != 1 || (edits != 0) == unreadable) {
					t.Errorf("cleaned = %d, database observations = %d, edits = %d", cleaned, observed, edits)
				}
				if got := blockedIPs(blocker); !slices.Contains(got, "192.0.2.61") {
					t.Errorf("blocked %v, want the attacker", got)
				}
				if !rec.delivered(suppressedDetailsMarker) {
					t.Error("the alert was not delivered")
				}
				if rec.delivered("auto_response_paused") != unreadable {
					t.Errorf("pause notice delivered = %t", !unreadable)
				}
			})
		}
	}
}

func TestUnreadableRulesKeepScoringChallengesAndIncidents(t *testing.T) {
	cfg, _, _ := suppressionResponseSetup(t)
	cfg.Challenge.Enabled = true
	resetIncidentForTestWithThreshold(2)
	SetIncidentConfigSource(func() *config.Config { return cfg })
	d := suppressionTestDaemon(t, cfg, nil)
	breakSuppressions(t, d)
	db := attackdb.NewForTest(nil)
	previousDB := attackdb.Global()
	attackdb.SetGlobal(db)
	t.Cleanup(func() { attackdb.SetGlobal(previousDB) })
	d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenges"))
	previousList := checks.GetChallengeIPList()
	checks.SetChallengeIPList(d.ipList)
	t.Cleanup(func() { checks.SetChallengeIPList(previousList) })

	now := time.Now()
	d.dispatchBatch([]alert.Finding{
		{Check: "api_auth_failure_realtime", Severity: alert.High, SourceIP: "192.0.2.27", Message: "authentication failure", Timestamp: now},
		{Check: "api_auth_failure_realtime", Severity: alert.High, SourceIP: "192.0.2.27", Message: "authentication failure for another user", Timestamp: now.Add(time.Second)},
	})
	if incidents := IncidentCorrelator().Snapshot(); len(incidents) != 1 || len(incidents[0].Findings) != 2 {
		t.Errorf("incidents = %+v", incidents)
	}
	d.dispatchBatch([]alert.Finding{
		smtpBruteForceFinding("192.0.2.25"),
		{Check: "wp_login_bruteforce", Severity: alert.High, SourceIP: "192.0.2.26", Message: "WordPress login brute force from 192.0.2.26", Timestamp: now},
	})
	if rec := db.LookupIP("192.0.2.25"); rec == nil || rec.EventCount != 1 || rec.AttackCounts[attackdb.AttackBruteForce] != 1 {
		t.Errorf("attack record = %+v", rec)
	}
	if !d.ipList.Contains("192.0.2.26") {
		t.Error("challenge was not issued")
	}
	if incidents := IncidentCorrelator().Snapshot(); len(incidents) != 2 {
		t.Errorf("expected a separate mail incident, got %+v", incidents)
	}
}

type suppressionEvents []alert.Finding

func (events *suppressionEvents) Publish(f alert.Finding) { *events = append(*events, f) }

// PHP Shield groups all sites visited by one scanner. A rule for one site
// must not mute the others or change which evidence reaches enforcement.
func TestPathSuppressionBeforeAlertDeduplication(t *testing.T) {
	for _, path := range []string{"dispatch", "startup", "control", "replay"} {
		t.Run(path, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			muted, visible := phpShieldReReport("BLOCK_WEBSHELL")(t)
			if muted.Key() != visible.Key() || muted.FilePath == visible.FilePath {
				t.Fatal("expected reports for different sites with one alert key")
			}
			rules := checkWideSuppression(muted.Check)
			rules[0].PathPattern = muted.FilePath
			d := suppressionTestDaemon(t, cfg, rules)
			previous, bus := alert.CentralHook, alert.FindingBus
			t.Cleanup(func() {
				alert.SetCentralHook(previous)
				alert.FindingBus = bus
			})
			var events suppressionEvents
			alert.FindingBus = &events
			var enforced []string
			alert.SetCentralHook(func(f alert.Finding) {
				if f.Check == muted.Check {
					enforced = append(enforced, f.FilePath)
				}
			})
			runSuppressionBatch(t, d, path, []alert.Finding{muted, visible, visible})
			if hook.count(muted.FilePath) != 0 || hook.count(visible.FilePath) != 1 {
				t.Errorf("webhooks for muted and visible paths = %d, %d", hook.count(muted.FilePath), hook.count(visible.FilePath))
			}
			if len(events) != 1 || events[0].FilePath != visible.FilePath {
				t.Errorf("event stream got %+v, want only the visible path", events)
			}
			if !slices.Equal(enforced, []string{muted.FilePath}) {
				t.Errorf("enforcement received %v, want the first report once", enforced)
			}
		})
	}
}

// Standing decides whether an address may be blocked. Suppressions do not
// gate blocking, so a compromised login loses it while the rules are broken.
func TestUnreadableRulesStillRevokeStanding(t *testing.T) {
	d := newTestDaemon(t)
	standingFor(d)
	breakSuppressions(t, d)
	d.dispatchBatch([]alert.Finding{compromiseOf("mail_account_compromised", "alice@example.com")})
	aliceLostStanding(t, d)
}

// A spray verdict can be the first report of a stolen login. Its mailbox
// must lose the trust that excuses IP blocks even without a ledger entry.
func TestSuppressionKeepsLoginStandingDecisions(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, mode := range []string{"allowed", "muted", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			db, calls := evidenceCase(t)
			clock := &staticClock{t: standingBase}
			d := loginResponseDaemon(t, eximAutoHoldConfig(), newLoginStanding(clock.Now))
			const mailbox = "real@victim.example"
			const alias = "real+victim.example"
			earnStanding(t, d.loginStanding, standingIP, mailbox, alias, otherBox)
			f := sprayFinding(protoSMTP, "192.0.2.61", &sprayVerdict{
				Mailbox: mailbox, Rule: sprayRuleCompromise, Block: true,
			}, sprayEnforce, time.Now())
			f.Observation = alert.Observation{Producer: string(checks.ProducerMailJournal)}
			want := 0
			switch mode {
			case "muted":
				if err := d.store.SaveSuppressions(checkWideSuppression(f.Check)); err != nil {
					t.Fatal(err)
				}
			case "unreadable":
				breakSuppressions(t, d)
			case "allowed":
				want = 1
			}
			untrusted := f
			untrusted.Observation = fileMailObs
			d.dispatchBatch([]alert.Finding{untrusted})
			if !hasRow(d.loginStanding, standingIP, mailbox) || !hasRow(d.loginStanding, standingIP, alias) {
				t.Fatal("a file log revoked standing")
			}
			d.dispatchBatch([]alert.Finding{f})
			if hasRow(d.loginStanding, standingIP, mailbox) || !hasRow(d.loginStanding, standingIP, otherBox) {
				t.Error("expected only the compromised mailbox to lose login standing")
			}
			if hasRow(d.loginStanding, standingIP, alias) {
				t.Error("the compromised mailbox kept standing under a cPanel alias")
			}
			if e, err := db.GetMailboxEvidence(mailbox); err != nil || len(e.Signals) != want || e.ReportedAt != nil || len(*calls) != 0 {
				t.Errorf("evidence = %+v, err = %v, mail calls = %v", e, err, *calls)
			}
		})
	}
}

// A scan timeout discards the rest of the batch. A notice in that tail
// must not prevent dispatch from warning about the queued findings.
func TestSuppressionPauseDroppedFromScan(t *testing.T) {
	cfg, hook := emailRepeatSetup(t)
	cfg.AutoResponse.Enabled = true
	d := openRepeatDaemon(t, cfg)
	breakSuppressions(t, d)
	d.alertCh = make(chan alert.Finding, 1)
	batch := []alert.Finding{{Check: "world_writable_php", Severity: alert.High, Message: "Writable file"}}
	_, err := d.store.SuppressionsForResponse()
	paused := checks.SuppressionsPause(cfg, err, batch)
	if paused == nil {
		t.Fatal("scan did not report unreadable rules")
	}
	d.enqueueScanAlertsWithin(append(batch, alert.Finding{Check: "other"}, *paused), "scan", time.Millisecond)
	got := drainAlertCh(d)
	if len(got) != 1 || got[0].Check != batch[0].Check || d.DroppedAlerts() != 2 {
		t.Fatalf("queued = %+v, dropped = %d", got, d.DroppedAlerts())
	}
	d.dispatchBatch(got)
	if hook.count(batch[0].Check) != 1 || hook.count("auto_response_paused") != 1 {
		t.Errorf("delivered detections = %d, pauses = %d", hook.count(batch[0].Check), hook.count("auto_response_paused"))
	}
}

// The detection can take the last place in the nonblocking monitor queue.
// The dispatcher must still be able to report the failed read that hour.
func TestInlineSuppressionPauseWithFullQueue(t *testing.T) {
	for _, test := range []struct{ check, body string }{
		{"webshell_content_realtime", quarantineShell},
		{"signature_match_realtime", "<?php /* EVIL_MARKER_C " + string(variedText(4096)) + " */"},
	} {
		t.Run(test.check, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			useRealtimeRules(t, realtimeOrderedRules)
			fm, root := quarantineMonitor(t)
			fm.cfg.Alerts = cfg.Alerts
			d := openRepeatDaemon(t, fm.cfg)
			breakSuppressions(t, d)
			d.alertCh = make(chan alert.Finding, 1)
			fm.alertCh = d.alertCh
			path := filepath.Join(root, "reported.php")
			if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if !fm.checkPHPContent(openRawFd(t, path), path, "") {
				t.Fatal("no detection")
			}
			batch := drainAlertCh(d)
			if len(batch) != 1 || batch[0].Check != test.check || fm.droppedAlerts != 1 {
				t.Fatalf("batch = %+v, dropped = %d, want only the pause dropped", batch, fm.droppedAlerts)
			}
			d.dispatchBatch(batch)
			if hook.count(test.check) != 1 || hook.count("auto_response_paused") != 1 {
				t.Errorf("delivered detections = %d, pauses = %d", hook.count(test.check), hook.count("auto_response_paused"))
			}
			if body, err := os.ReadFile(path); err != nil || string(body) != test.body {
				t.Errorf("file changed while rules were unreadable: %v", err)
			}
		})
	}
}

func TestAFAlgReactionHonorsSuppression(t *testing.T) {
	for _, test := range []string{"check", "unverified path", "unreadable", "repaired before dispatch", "full queue"} {
		t.Run(test, func(t *testing.T) {
			cfg, _, rec := suppressionResponseSetup(t)
			cfg.AutoResponse.Enabled = false
			cfg.AutoResponse.CopyFailKillProcess = true
			d := suppressionTestDaemon(t, cfg, nil)
			cfg.StatePath = d.store.Directory()
			captureActionRecords(t)
			old := signalAFAlgProcess
			t.Cleanup(func() { signalAFAlgProcess = old })
			attempts := 0
			signalAFAlgProcess = func(context.Context, int, syscall.Signal, func() error) error {
				attempts++
				return nil
			}
			const check = "af_alg_socket_use"
			rules := checkWideSuppression(check)
			if test == "unverified path" {
				rules[0].PathPattern = "/tmp/exploit"
			}
			unreadable := test == "unreadable" || test == "repaired before dispatch" || test == "full queue"
			if unreadable {
				breakSuppressions(t, d)
			} else if err := d.store.SaveSuppressions(rules); err != nil {
				t.Fatal(err)
			}
			if test == "full queue" {
				d.alertCh = make(chan alert.Finding, 1)
			}
			l := &AFAlgAuditListener{cfg: cfg, alertCh: d.alertCh}
			l.handleLine(sampleAFAlgLine)
			got := drainAlertCh(d)
			if len(findingsOf(got, check)) != 1 {
				t.Fatalf("lost detection: %+v", got)
			}
			if test == "repaired before dispatch" {
				if err := d.store.SaveSuppressions(nil); err != nil {
					t.Fatal(err)
				}
			}
			d.dispatchBatch(got)
			want := 0
			if test == "unverified path" {
				want = 1
			}
			if attempts != want || rec.delivered(check) != (test != "check") || rec.delivered("auto_response_paused") != unreadable {
				t.Errorf("attempts = %d, alert = %t, pause = %t", attempts, rec.delivered(check), rec.delivered("auto_response_paused"))
			}
		})
	}
}

func TestAFAlgReactionRulesDuringSignal(t *testing.T) {
	for _, change := range []string{"unrelated", "suppressed", "unreadable"} {
		t.Run(change, func(t *testing.T) {
			cfg, _, _ := suppressionResponseSetup(t)
			cfg.AutoResponse.CopyFailKillProcess = true
			d := suppressionTestDaemon(t, cfg, nil)
			cfg.StatePath = d.store.Directory()
			sink := captureActionRecords(t)
			line := strings.NewReplacer("1761826283.452", eventTimestamp(time.Second), "uid=1001", "uid="+currentUID()).Replace(sampleAFAlgLine)
			fakeAFAlgProc(t, 4242, "/tmp/exploit", 1000, 100)
			old := signalAFAlgProcess
			t.Cleanup(func() { signalAFAlgProcess = old })
			attempted, signaled := false, false
			signalAFAlgProcess = func(_ context.Context, _ int, _ syscall.Signal, verify func() error) error {
				attempted = true
				if change == "unreadable" {
					breakSuppressions(t, d)
				} else {
					check := "af_alg_socket_use"
					if change == "unrelated" {
						check = "suspicious_process"
					}
					if err := d.store.SaveSuppressions(checkWideSuppression(check)); err != nil {
						t.Fatal(err)
					}
				}
				err := verify()
				signaled = err == nil
				return err
			}
			listener := &AFAlgAuditListener{cfg: cfg, alertCh: d.alertCh}
			listener.handleLine(line)
			got := drainAlertCh(d)
			pauses := findingsOf(got, "auto_response_paused")
			if len(findingsOf(got, "af_alg_socket_use")) != 1 || (change == "unreadable" && (len(pauses) != 1 || pauses[0].DedupKey != "suppressions")) || (change != "unreadable" && len(pauses) != 0) {
				t.Errorf("reaction alerts = %+v", got)
			}
			want := actionlog.Refused
			if change == "unrelated" {
				want = actionlog.Applied
			}
			if !attempted || signaled != (change == "unrelated") || len(sink.records) != 1 || sink.records[0].Result != want {
				t.Fatalf("attempted = %t, signaled = %t, actions = %+v", attempted, signaled, sink.records)
			}
		})
	}
}

func TestMailEvidenceRechecksAfterEachMailbox(t *testing.T) {
	for _, unreadable := range []bool{false, true} {
		t.Run(map[bool]string{false: "suppressed", true: "unreadable"}[unreadable], func(t *testing.T) {
			d := newTestDaemon(t)
			d.cfg.StatePath = d.store.Directory()
			d.cfg.AutoResponse.Enabled = true
			first := stolenLogin("first@example.com", alert.Critical)
			second := stolenLogin("second@example.com", alert.Critical)
			var seen []string
			respond := func(_ *config.Config, findings []alert.Finding) []alert.Finding {
				seen = append(seen, findings[0].Mailbox)
				if unreadable {
					breakSuppressions(t, d)
				} else if err := d.store.SaveSuppressions(checkWideSuppression(second.Check)); err != nil {
					t.Fatal(err)
				}
				return nil
			}
			got := d.respondToMailEvidence(d.cfg, []alert.Finding{first, second}, respond)
			if !slices.Equal(seen, []string{first.Mailbox}) || !unreadable && len(got) != 0 || unreadable && (len(got) != 1 || got[0].Check != "auto_response_paused") {
				t.Fatalf("responded to %v, actions = %+v", seen, got)
			}
		})
	}
}

func TestUnreadableRulesPauseMailboxSuspension(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		t.Run(path, func(t *testing.T) {
			db, calls := evidenceCase(t)
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			cfg := eximAutoHoldConfig()
			cfg.StatePath = t.TempDir()
			d := suppressionTestDaemon(t, cfg, nil)
			f := exfilFinding(t, time.Now().Add(-time.Hour))
			observeMailboxSignal(cfg, f.Mailbox, newCountry("DE", time.Now()))
			before := len(*calls)
			breakSuppressions(t, d)
			runSuppressionBatch(t, d, path, []alert.Finding{f})
			if n := len(*calls); n != before {
				t.Fatalf("mail server was called %d times with unreadable rules", n-before)
			}
			if e, err := db.GetMailboxEvidence(f.Mailbox); err != nil || len(e.Signals) != 1 || e.Signals[0].Kind != signalNewCountry || e.ReportedAt != nil {
				t.Fatalf("unreadable rules must leave the existing evidence alone: %+v, %v", e, err)
			}
			// The next report acts once the rules are repaired.
			if err := os.Remove(filepath.Join(d.store.Directory(), "suppressions.json")); err != nil {
				t.Fatal(err)
			}
			f.Timestamp = time.Now()
			runSuppressionBatch(t, d, path, []alert.Finding{f})
			if len(*calls) == before {
				t.Fatal("the mailbox was not suspended after the repair")
			}
		})
	}
}

func TestUnreadableRulesSkipStolenLoginEvidence(t *testing.T) {
	db, calls := evidenceCase(t)
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	cfg := eximAutoHoldConfig()
	cfg.StatePath = t.TempDir()
	d := suppressionTestDaemon(t, cfg, nil)
	f := stolenLogin("real@victim.example", alert.Critical)
	breakSuppressions(t, d)
	d.dispatchBatch([]alert.Finding{f})
	if e, err := db.GetMailboxEvidence(f.Mailbox); err != nil || len(e.Signals) != 0 || e.ReportedAt != nil {
		t.Fatalf("recorded a login with unreadable rules: %+v, %v", e, err)
	}
	if err := d.store.SaveSuppressions(checkWideSuppression(f.Check)); err != nil {
		t.Fatal(err)
	}
	if got := observeMailboxSignal(cfg, f.Mailbox, newCountry("DE", time.Now())); len(got) != 0 || len(*calls) != 0 {
		t.Fatalf("new login acted on skipped evidence: %+v, calls %v", got, *calls)
	}
}

func TestUnreadableRulesDoNotQueuePreloadRemoval(t *testing.T) {
	d, _ := preloadTestDaemon(t)
	d.cfg.StatePath = d.store.Directory()
	breakSuppressions(t, d)
	d.dispatchBatch([]alert.Finding{preloadChange()})
	if n := len(d.preloadChanges); n != 0 {
		t.Fatalf("queued %d preload changes while rules were unreadable", n)
	}
}

// Analysis uses the same rules as dispatch, including after a reload.
func TestPHPEscalationWorkerUsesOpenStore(t *testing.T) {
	cfg, _ := emailRepeatSetup(t)
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	d := suppressionTestDaemon(t, cfg, nil)
	const check = "obfuscated_php_realtime"
	if err := d.store.SaveSuppressions(checkWideSuppression("webshell_content_realtime")); err != nil {
		t.Fatal(err)
	}
	other := openRepeatDaemon(t, cfg)
	if err := other.store.SaveSuppressions(checkWideSuppression(check)); err != nil {
		t.Fatal(err)
	}
	// Report the worker's candidates without reading PHP files.
	old := escalateRealtimePHP
	escalateRealtimePHP = checks.RealtimePHPEscalationCandidates
	t.Cleanup(func() { escalateRealtimePHP = old })
	startPHPEscalationWorker(t, d)
	d.queuePHPEscalations([]alert.Finding{
		{Check: "webshell_content_realtime", Severity: alert.Critical, FilePath: "/home/alice/public_html/muted.php"},
		{Check: check, Severity: alert.Critical, FilePath: "/home/alice/public_html/first.php"},
		{Check: "php_dropper_realtime", Severity: alert.Critical, FilePath: "/home/alice/public_html/second.php"},
	})
	if got := receivePHPEscalation(t, d); got.Check != check {
		t.Errorf("first verdict came from %s, want %s", got.Check, check)
	}
}

// Neither worker can rely on another dispatch seeing the same read
// failure. It can start late or the operator can repair the rules first.
func TestWorkerReportsSuppressionReadFailure(t *testing.T) {
	t.Run("preload", func(t *testing.T) {
		d, seen := preloadTestDaemon(t)
		d.dispatchBatch([]alert.Finding{preloadChange()})
		if len(d.preloadChanges) != 1 {
			t.Fatal("expected a pending preload change")
		}
		breakSuppressions(t, d)
		f := <-d.preloadChanges
		d.answerPreloadChange(f)
		d.answerPreloadChange(f)
		if got := drainAlertCh(d); len(seen) != 0 || len(got) != 1 || got[0].Check != "auto_response_paused" {
			t.Fatalf("worker calls = %d, notices = %+v", len(seen), got)
		}
	})
	t.Run("package permissions", func(t *testing.T) {
		d := newTestDaemon(t)
		d.cfg.AutoResponse.Enabled, d.cfg.AutoResponse.EnforcePermissions = true, true
		calls := stubPrivilegeBits(t)
		breakSuppressions(t, d)
		d.processScanFindings(d.cfg, []alert.Finding{addedBitFinding()}, nil, "test")
		got := alertedChecks(drainAlertCh(d))
		if *calls != 0 || len(got) != 2 || got["rpm_integrity"] != 1 || got["auto_response_paused"] != 1 {
			t.Fatalf("worker calls = %d, alerts = %v", *calls, got)
		}
	})
}

// The open store owns the rules, even if the configuration already
// points at a different directory.
func TestUnreadableStoreRulesPreventBatchQuarantine(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		for _, broken := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/readable", true: "/unreadable"}[broken], func(t *testing.T) {
				fm, root := quarantineMonitor(t)
				d := suppressionTestDaemon(t, fm.cfg, nil)
				if broken {
					breakSuppressions(t, d)
				}
				file := filepath.Join(root, "sample")
				if err := os.WriteFile(file, []byte("sample"), 0o600); err != nil {
					t.Fatal(err)
				}
				runSuppressionBatch(t, d, path, []alert.Finding{{
					Check: "backdoor_binary", Severity: alert.Critical, FilePath: file, Message: "test file",
				}})
				if _, err := os.Stat(file); broken && err != nil || !broken && !os.IsNotExist(err) {
					t.Errorf("unreadable = %t, stat after dispatch = %v", broken, err)
				}
			})
		}
	}
}

func TestUnreadableRulesReportWPCronOnlyScan(t *testing.T) {
	for _, source := range []string{"scheduled", "control"} {
		t.Run(source, func(t *testing.T) {
			d := newTestDaemon(t)
			cfg := d.cfg
			cfg.StatePath = d.store.Directory()
			cfg.AutoResponse.Enabled, cfg.AutoResponse.FixWPCron = true, true
			breakSuppressions(t, d)
			defer stubAutoFixWPCron(func(*config.Config, []alert.Finding) ([]alert.Finding, []string) {
				t.Fatal("attempted to change WP-Cron")
				return nil, nil
			})()
			batch := []alert.Finding{perfWPCronFinding("alice", "/home/alice/public_html/wp-config.php")}
			for range 2 {
				if source == "control" {
					(&ControlListener{d: d}).recordTierRunFindings(cfg, batch, nil, nil, true, true)
				} else {
					d.processScanFindings(cfg, batch, nil, "test")
				}
			}
			if got := drainAlertCh(d); len(got) != 1 || got[0].Check != "auto_response_paused" || got[0].DedupKey != "suppressions" {
				t.Fatalf("want one pause and no performance warning, got %+v", got)
			}
		})
	}
}

func TestUnreadableRulesKeepYARAPauseSilent(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		t.Run(path, func(t *testing.T) {
			cfg, _, rec := suppressionResponseSetup(t)
			cfg.AutoResponse.QuarantineFiles = true
			d := suppressionTestDaemon(t, cfg, nil)
			cfg.StatePath = d.store.Directory()
			breakSuppressions(t, d)
			runSuppressionBatch(t, d, path, []alert.Finding{{
				Check: "yara_match_scheduled", Severity: alert.Critical, FilePath: filepath.Join(cfg.StatePath, "sample"),
				Message: "test match", Details: suppressedDetailsMarker, RuleMayQuarantine: true,
			}})
			if !rec.delivered(suppressedDetailsMarker) || rec.delivered("auto_response_paused") {
				t.Error("expected a YARA detection without a pause notice")
			}
			runSuppressionBatch(t, d, path, []alert.Finding{checks.PreloadEntryFinding()})
			if !rec.delivered("auto_response_paused") {
				t.Error("YARA consumed the pause notice for the next response")
			}
		})
	}
}

func TestWPCronForwardsPauseDuringFix(t *testing.T) {
	d := newTestDaemon(t)
	cfg := d.cfg
	cfg.AutoResponse.Enabled, cfg.AutoResponse.FixWPCron = true, true
	defer stubAutoFixWPCron(func(*config.Config, []alert.Finding) ([]alert.Finding, []string) {
		return []alert.Finding{
			{Check: "auto_response", Message: "first site fixed"},
			{Check: "auto_response_paused", Severity: alert.Warning, DedupKey: "suppressions"},
		}, nil
	})()
	d.processScanFindings(cfg, []alert.Finding{perfWPCronFinding("alice", "/home/alice/site/wp-config.php")}, nil, "test")
	if got := drainAlertCh(d); len(got) != 1 || got[0].Check != "auto_response_paused" {
		t.Errorf("wanted only the pause notice, got %+v", got)
	}
}

func TestUnreadableRulesPauseWPCronFix(t *testing.T) {
	d := newTestDaemon(t)
	called := false
	defer stubAutoFixWPCron(func(*config.Config, []alert.Finding) ([]alert.Finding, []string) {
		called = true
		return nil, nil
	})()
	breakSuppressions(t, d)
	d.applyWPCronAutoFix(d.currentCfg(), []alert.Finding{perfWPCronFinding("alice", "/home/alice/public_html/wp-config.php")})
	if called {
		t.Fatal("wp-config.php was edited with unreadable rules")
	}
}

// A script crosses its limit in one finding. The freezer must remember it
// while the rules are unreadable and decide once they can be read again.
func TestUnreadableRulesHoldRelayForLater(t *testing.T) {
	cfg, _, _ := suppressionResponseSetup(t)
	cfg.AutoResponse.PHPRelay.Freeze = boolPtr(true)
	cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 60
	d := suppressionTestDaemon(t, cfg, nil)
	psw := newPerScriptWindow()
	psw.getOrCreate("k:/p", "u").recordActive("11abcdefghij1234", time.Now(), "")
	var args [][]string
	freezer := newAutoFreezer(psw, cfg, t.TempDir(), "/usr/sbin/exim",
		&fakeRunner{onRun: func() {}, recordArgs: &args}, &fakeAuditor{}, nil, neverDryRun)
	d.autoFreezer.Store(freezer)
	breakSuppressions(t, d)
	d.dispatchBatch([]alert.Finding{
		{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "k:/p", CPUser: "u", Severity: alert.Critical, Message: "PHP relay abuse"},
		{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "k:/n", CPUser: "u", RelayFromNetwork: true, Severity: alert.Critical, Message: "network"},
	})
	if len(args) != 0 || len(freezer.holds) != 1 {
		t.Fatalf("froze %v and held %d scripts, want none frozen and one held", args, len(freezer.holds))
	}
}

func TestRelayFreezePausesOnUnreadableRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newRelayQueue(t)
		var last string
		for range 32 {
			last = q.send("usera", relayScript, relayClient)
		}
		calls, holds := q.calls, len(q.af.holds)
		if holds == 0 || q.frozen[last] {
			t.Fatalf("precondition: %d holds, last message frozen = %t", holds, q.frozen[last])
		}
		var readable atomic.Bool
		var failures atomic.Int32
		ctx, cancel := context.WithCancel(t.Context())
		go q.af.run(ctx, q.eng, func() (func(alert.Finding) bool, error) {
			if !readable.Load() {
				return nil, errors.New("unreadable")
			}
			return q.exempt, nil
		}, func(error) { failures.Add(1) })
		time.Sleep(3 * relayFreezeInterval)
		synctest.Wait()
		if failures.Load() == 0 {
			t.Error("the sweep did not report the unreadable rules")
		}
		if q.calls != calls || len(q.af.holds) != holds {
			t.Errorf("froze %d messages and kept %d of %d holds", q.calls-calls, len(q.af.holds), holds)
		}
		readable.Store(true)
		time.Sleep(3 * relayFreezeInterval)
		synctest.Wait()
		q.requireFrozen(true, last)
		cancel()
		synctest.Wait()
	})
}

// A script deferred by the dispatcher while a sweep is reading the rules
// must wait for the next snapshot. The old one may predate its suppression.
func TestRelayHoldsAddedDuringRuleReadWaitForNextSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newRelayQueue(t)
		q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
		q.cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 0
		q.p.alerter = func(f alert.Finding) { q.found = append(q.found, f) }
		first := []string{q.send("usera", relayScript, relayClient), q.send("usera", relayScript, relayClient)}
		q.af.holdForLater(q.found)
		var second []string
		for range 2 {
			second = append(second, q.send("userb", "site-b.example/index.php", relayClient))
		}
		if len(q.found) != 2 {
			t.Fatalf("findings = %+v", q.found)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reads := 0
		go q.af.run(ctx, q.eng, func() (func(alert.Finding) bool, error) {
			reads++
			if reads == 1 {
				q.af.holdForLater(q.found[1:])
				return q.exempt, nil
			}
			return func(f alert.Finding) bool { return f.CPUser == "userb" }, nil
		}, func(err error) { t.Error(err) })
		time.Sleep(3 * relayFreezeInterval)
		synctest.Wait()
		q.requireFrozen(true, first...)
		q.requireFrozen(false, second...)
		if reads < 2 || len(q.af.holds) != 1 || q.calls != 2 {
			t.Fatalf("reads = %d, holds = %d, freezes = %d, frozen = %v", reads, len(q.af.holds), q.calls, q.frozen)
		}
	})
}

func TestRelaySweepReportsUnreadableRulesOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newRelayQueue(t)
		d := suppressionTestDaemon(t, q.cfg, nil)
		for range 32 {
			q.send("usera", relayScript, relayClient)
		}
		holds, calls := len(q.af.holds), q.calls
		if holds == 0 {
			t.Fatal("wanted a live hold")
		}
		breakSuppressions(t, d)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go q.af.run(ctx, q.eng, d.relayFreezeExemptions(q.p.ignores), d.reportRelayPause)
		time.Sleep(3 * relayFreezeInterval)
		synctest.Wait()
		if got := drainAlertCh(d); len(got) != 1 || got[0].Check != "auto_response_paused" || got[0].DedupKey != "suppressions" || q.calls != calls || len(q.af.holds) != holds {
			t.Fatalf("alerts = %+v, new freezes = %d, holds = %d of %d", got, q.calls-calls, len(q.af.holds), holds)
		}
	})
}

func TestRelayRechecksBeforeDispatchFreeze(t *testing.T) {
	cfg, _, rec := suppressionResponseSetup(t)
	cfg.AutoResponse.PHPRelay.Freeze = boolPtr(true)
	cfg.AutoResponse.PHPRelay.MaxActionsPerMinute = 60
	d := suppressionTestDaemon(t, cfg, nil)
	psw := newPerScriptWindow()
	psw.getOrCreate("k:/p", "u").recordActive("11abcdefghij1234", time.Now(), "")
	var args [][]string
	freezer := newAutoFreezer(psw, cfg, t.TempDir(), "/usr/sbin/exim",
		&fakeRunner{onRun: func() {}, recordArgs: &args}, &fakeAuditor{}, nil, neverDryRun)
	d.autoFreezer.Store(freezer)
	prev := autoFixPermissions
	t.Cleanup(func() { autoFixPermissions = prev })
	autoFixPermissions = func(*config.Config, []alert.Finding) ([]alert.Finding, []string) {
		breakSuppressions(t, d)
		return nil, nil
	}
	d.dispatchBatch([]alert.Finding{{
		Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "k:/p", CPUser: "u", Severity: alert.Critical, Message: "PHP relay abuse",
	}})
	if len(args) != 0 || len(freezer.holds) != 1 || !rec.delivered("auto_response_paused") {
		t.Errorf("froze %v, holds = %d, pause = %t", args, len(freezer.holds), rec.delivered("auto_response_paused"))
	}
}

func TestRelayDispatchUsesRenewedHold(t *testing.T) {
	q := newRelayQueue(t)
	id := q.send("usera", relayScript, relayClient)
	f := alert.Finding{
		Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "site-a.example:/form.php", CPUser: "usera", Timestamp: q.now,
	}
	renewed := f
	renewed.Timestamp = f.Timestamp.Add(time.Second)
	q.af.Apply(noRelayExemptions, []alert.Finding{f, renewed})
	q.requireFrozen(true, id)
	h := freezeHold{scriptOwner{script: f.ScriptKey, user: f.CPUser}, f.Path}
	if q.calls != 1 || len(q.af.holds) != 1 || !q.af.holds[h].Timestamp.Equal(renewed.Timestamp) {
		t.Errorf("freezes = %d, holds = %+v", q.calls, q.af.holds)
	}
	q.af.holdForLater([]alert.Finding{f})
	if !q.af.holds[h].Timestamp.Equal(renewed.Timestamp) {
		t.Error("replaying an older finding shortened the live hold")
	}
}

// Shutdown findings describe the old queue. Only the sweep knows whether
// the same script still exceeds its limit after startup.
func TestPendingRelayChecksCurrentLimit(t *testing.T) {
	for _, mode := range []string{"readable", "unreadable", "suppressed"} {
		t.Run(mode, func(t *testing.T) {
			resetIncidentForTest()
			t.Cleanup(resetIncidentForTest)
			q := newRelayQueue(t)
			q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
			q.cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 0
			d := suppressionTestDaemon(t, q.cfg, nil)
			d.autoFreezer.Store(q.af)
			f := alert.Finding{
				Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "site-a.example:/form.php", CPUser: "usera",
				Severity: alert.Critical, Message: "Relay limit reached", Timestamp: q.now.Add(-time.Minute),
			}
			switch mode {
			case "unreadable":
				breakSuppressions(t, d)
			case "suppressed":
				if err := d.store.SaveSuppressions(checkWideSuppression(f.Check)); err != nil {
					t.Fatal(err)
				}
			}
			q.p.alerter = func(alert.Finding) {} // still in cooldown
			first := q.send("usera", relayScript, relayClient)
			runSuppressionBatch(t, d, "replay", []alert.Finding{f})
			if err := d.store.SaveSuppressions(nil); err != nil {
				t.Fatal(err)
			}
			q.tick(time.Second)
			q.requireFrozen(false, first)
			second := q.send("usera", relayScript, relayClient)
			q.tick(time.Second)
			q.requireFrozen(mode != "suppressed", first, second)
		})
	}
}

type changingRelayRunner struct {
	*relayQueue
	change func()
}

func (r changingRelayRunner) Run(ctx context.Context, bin string, args []string) (string, error) {
	stderr, err := r.relayQueue.Run(ctx, bin, args)
	if r.calls == 1 {
		r.change()
	}
	return stderr, err
}

func TestRelayRechecksRulesBetweenCommands(t *testing.T) {
	for _, path := range []string{"dispatch", "sweep"} {
		for _, change := range []string{"suppress", "unreadable"} {
			t.Run(path+"/"+change, func(t *testing.T) {
				resetIncidentForTest()
				t.Cleanup(resetIncidentForTest)
				q := newRelayQueue(t)
				q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
				q.cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 0
				d := suppressionTestDaemon(t, q.cfg, nil)
				d.autoFreezer.Store(q.af)
				q.p.alerter = func(f alert.Finding) { q.found = append(q.found, f) }
				for range 2 {
					q.send("usera", relayScript, relayClient)
				}
				if len(q.found) != 1 {
					t.Fatalf("findings = %+v", q.found)
				}
				q.af.runner = changingRelayRunner{q, func() {
					if change == "unreadable" {
						breakSuppressions(t, d)
					} else if err := d.store.SaveSuppressions(checkWideSuppression(q.found[0].Check)); err != nil {
						t.Fatal(err)
					}
				}}
				sweep := func(wantErr bool) {
					err := q.af.sweep(t.Context(), q.eng, d.relayFreezeExemptions(q.p.ignores), q.now)
					if (err != nil) != wantErr {
						t.Fatalf("sweep error = %v, want error = %v", err, wantErr)
					}
				}
				if path == "dispatch" {
					d.dispatchBatch(q.found)
				} else {
					q.af.holdForLater(q.found)
					sweep(change == "unreadable")
				}
				holds, freezes := 0, 1
				if change == "unreadable" {
					holds, freezes = 1, 2
				}
				if q.calls != 1 || len(q.af.holds) != holds {
					t.Fatalf("before repair: freezes = %d, holds = %d", q.calls, len(q.af.holds))
				}
				if err := d.store.SaveSuppressions(nil); err != nil {
					t.Fatal(err)
				}
				sweep(false)
				if q.calls != freezes || len(q.frozen) != freezes {
					t.Fatalf("after repair: freezes = %d, frozen = %v", q.calls, q.frozen)
				}
			})
		}
	}
}

// Dispatch may need the freezer lock before it can drain the alert queue.
func TestRelayPauseWaitsWithoutFreezerLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newRelayQueue(t)
		q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
		q.cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 0
		d := suppressionTestDaemon(t, q.cfg, nil)
		d.alertCh = make(chan alert.Finding, 1)
		d.alertCh <- alert.Finding{Check: "busy"}
		q.p.alerter = func(f alert.Finding) { q.af.holdForLater([]alert.Finding{f}) }
		for range 2 {
			q.send("usera", relayScript, relayClient)
		}
		q.af.runner = changingRelayRunner{q, func() {
			if err := os.WriteFile(filepath.Join(d.store.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
				t.Error(err)
			}
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go q.af.run(ctx, q.eng, d.relayFreezeExemptions(q.p.ignores), d.reportRelayPause)
		time.Sleep(2 * relayFreezeInterval)
		synctest.Wait()
		if q.af.mu.TryLock() {
			q.af.mu.Unlock()
		} else {
			t.Error("freezer holds the lock while waiting for the dispatcher")
		}
		<-d.alertCh
		synctest.Wait()
		if got := drainAlertCh(d); q.calls != 1 || len(got) != 1 || got[0].Check != "auto_response_paused" {
			t.Fatalf("freezes = %d, notices = %+v", q.calls, got)
		}
	})
}

// Exercise the real path from the spool through dispatch to the next tick.
// The scripts report identical counts and neither sends another finding.
func TestRelayFreezeAfterSuppressionRepair(t *testing.T) {
	for _, repair := range []string{"suppress check", "suppress one path", "ignore one script"} {
		t.Run(repair, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				resetIncidentForTest()
				t.Cleanup(resetIncidentForTest)
				q := newRelayQueue(t)
				q.cfg.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 2
				q.cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients = 0
				d := suppressionTestDaemon(t, q.cfg, nil)
				q.cfg.StatePath = d.store.Directory()
				d.autoFreezer.Store(q.af)
				q.p.alerter = func(f alert.Finding) { q.found = append(q.found, f) }
				breakSuppressions(t, d)
				first := []string{q.send("usera", relayScript, relayClient), q.send("usera", relayScript, relayClient)}
				const secondScript = "site-b.example/index.php"
				second := []string{q.send("userb", secondScript, relayClient), q.send("userb", secondScript, relayClient)}
				if len(q.found) != 2 || q.found[0].Message != q.found[1].Message {
					t.Fatalf("expected two scripts at the same limit, got %+v", q.found)
				}
				if repair == "suppress one path" {
					// A queued finding can carry file attribution. The
					// checker needs the original finding for each hold.
					q.found[0].FilePath = "/home/usera/public_html/index.php"
					q.found[1].FilePath = "/home/userb/public_html/index.php"
				}
				d.dispatchBatch(q.found)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go q.af.run(ctx, q.eng, d.relayFreezeExemptions(q.p.ignores), d.reportRelayPause)
				tick := func() {
					time.Sleep(3 * relayFreezeInterval)
					synctest.Wait()
				}
				tick()
				if n := len(q.af.holds); n != 2 || q.calls != 0 {
					t.Fatalf("unreadable rules: holds = %d, freezes = %d", n, q.calls)
				}
				freezeSecond := repair != "suppress check"
				rules := checkWideSuppression(q.found[0].Check)
				switch repair {
				case "suppress one path":
					rules[0].PathPattern = q.found[0].FilePath
				case "ignore one script":
					q.p.ignores.Add(q.found[0].ScriptKey, time.Now().Add(time.Hour), "test", "")
					rules = nil
				}
				if err := d.store.SaveSuppressions(rules); err != nil {
					t.Fatal(err)
				}
				tick()
				q.requireFrozen(false, first...)
				q.requireFrozen(freezeSecond, second...)
				// Removing a rule after the sweep must not revive an exempt hold.
				q.p.ignores.Remove(q.found[0].ScriptKey)
				if err := d.store.SaveSuppressions(nil); err != nil {
					t.Fatal(err)
				}
				tick()
				q.requireFrozen(false, first...)
				q.requireFrozen(freezeSecond, second...)
				want := 0
				if freezeSecond {
					want = 1
				}
				if len(q.af.holds) != want || q.calls != want*len(second) {
					t.Fatalf("after repair: holds = %d, freeze calls = %d", len(q.af.holds), q.calls)
				}
			})
		})
	}
}

func TestRelayFreezeExemptions(t *testing.T) {
	d := newTestDaemon(t)
	ignores := newIgnoreList()
	ignores.Add("k:/ignored", time.Now().Add(time.Hour), "test", "")
	relay := alert.Finding{Check: "email_php_relay_abuse", ScriptKey: "k:/p", Message: "relay"}
	ignored := relay
	ignored.ScriptKey = "k:/ignored"
	exempt, err := d.relayFreezeExemptions(ignores)()
	if err != nil || exempt(relay) || !exempt(ignored) {
		t.Fatalf("without rules: err = %v", err)
	}
	if err := d.store.SaveSuppressions(checkWideSuppression(relay.Check)); err != nil {
		t.Fatal(err)
	}
	if exempt, err := d.relayFreezeExemptions(ignores)(); err != nil || !exempt(relay) {
		t.Fatalf("suppressed script not exempt: %v", err)
	}
	breakSuppressions(t, d)
	if _, err := d.relayFreezeExemptions(ignores)(); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Fatalf("err = %v, want the unreadable rules", err)
	}
}
