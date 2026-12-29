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
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// breakSuppressions leaves rules nobody can read in the daemon's store.
func breakSuppressions(t *testing.T, d *Daemon) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.store.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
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

// Standing decides whether an address may be blocked. Suppressions do not
// gate blocking, so a compromised login loses it while the rules are broken.
func TestUnreadableRulesStillRevokeStanding(t *testing.T) {
	d := newTestDaemon(t)
	standingFor(d)
	breakSuppressions(t, d)
	d.dispatchBatch([]alert.Finding{compromiseOf("mail_account_compromised", "alice@example.com")})
	aliceLostStanding(t, d)
}

func TestUnreadableRulesPauseMailboxSuspension(t *testing.T) {
	for _, path := range []string{"dispatch", "startup"} {
		t.Run(path, func(t *testing.T) {
			_, calls := evidenceCase(t)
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
	d.autoFreezer = newAutoFreezer(psw, cfg, t.TempDir(), "/usr/sbin/exim",
		&fakeRunner{onRun: func() {}, recordArgs: &args}, &fakeAuditor{}, nil, neverDryRun)
	breakSuppressions(t, d)
	d.dispatchBatch([]alert.Finding{
		{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "k:/p", CPUser: "u", Severity: alert.Critical, Message: "PHP relay abuse"},
		{Check: "email_php_relay_abuse", Path: "volume", ScriptKey: "k:/n", CPUser: "u", RelayFromNetwork: true, Severity: alert.Critical, Message: "network"},
	})
	if len(args) != 0 || len(d.autoFreezer.holds) != 1 {
		t.Fatalf("froze %v and held %d scripts, want none frozen and one held", args, len(d.autoFreezer.holds))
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
		ctx, cancel := context.WithCancel(t.Context())
		go q.af.run(ctx, q.eng, func() (func(alert.Finding) bool, error) {
			if !readable.Load() {
				return nil, errors.New("unreadable")
			}
			return q.exempt, nil
		})
		time.Sleep(3 * relayFreezeInterval)
		synctest.Wait()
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
