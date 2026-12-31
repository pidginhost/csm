//go:build linux

package daemon

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/stalwartapi"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func TestDispatchedMailRulesForCPanelLoginAliases(t *testing.T) {
	for _, alias := range []string{"real+victim.example", "real%victim.example"} {
		for _, pattern := range []string{mutedMailbox, "victim.example", "other@victim.example"} {
			t.Run(alias+"/"+pattern, func(t *testing.T) {
				useHost(t, platform.PanelCPanel, platform.MTAExim)
				db, calls := evidenceCase(t)
				f := stolenLogin(alias, alert.Critical)
				f.BruteForced = true
				d := suppressionTestDaemon(t, eximAutoHoldConfig(), []state.SuppressionRule{{Check: f.Check, PathPattern: pattern}})
				got := d.respondToMailEvidence(checks.ResponseConfig(d.cfg, d.store), []alert.Finding{f}, stolenLoginResponses)
				e, err := db.GetMailboxEvidence(mutedMailbox)
				if err != nil {
					t.Fatal(err)
				}
				if pattern == "other@victim.example" {
					if len(got) != 1 || len(*calls) != 2 || len(e.Signals) != 1 {
						t.Fatalf("unrelated rule stopped the response: %+v, calls = %v, evidence = %+v", got, *calls, e)
					}
				} else if len(got) != 0 || len(*calls) != 0 || len(e.Signals) != 0 {
					t.Fatalf("muted login triggered a response: %+v, calls = %v, evidence = %+v", got, *calls, e)
				}
			})
		}
	}
}

func TestMailAuthRecoveryIgnoresAlertSuppression(t *testing.T) {
	const check = "mail_auth_backend_degraded"
	for _, mode := range []string{"muted", "unreadable", "unreadable with auto-response"} {
		t.Run(mode, func(t *testing.T) {
			cfg, hook := emailRepeatSetup(t)
			cfg.AutoResponse.Enabled = mode == "unreadable with auto-response"
			cfg.AutoResponse.MailAuthRecovery.RestartEnabled = true
			cfg.AutoResponse.MailAuthRecovery.DownGrace = "1m"
			cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour = 1
			d := openRepeatDaemon(t, cfg)
			wantOutage := 0
			if mode != "muted" {
				breakSuppressions(t, d)
				wantOutage = 1
			} else if err := d.store.SaveSuppressions(checkWideSuppression(check)); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Hour)
			restarts := 0
			d.authBackend.now = func() time.Time { return now }
			d.authBackend.probe = func() bool { return false }
			d.authBackend.restart = func() error { restarts++; return nil }
			for _, step := range []struct {
				after time.Duration
				want  string
			}{{0, check}, {time.Minute, "auto_response"}, {mailAuthRestartCooldown, ""}} {
				now = now.Add(step.after)
				if !d.emitAuthBackendFindings() || !d.authBackend.Degraded() {
					t.Fatal("outage tracking stopped")
				}
				batch := drainAlertCh(d)
				if step.want == "" {
					if len(batch) != 0 {
						t.Fatalf("hourly cap allowed another report: %+v", batch)
					}
					continue
				}
				if len(batch) != 1 || batch[0].Check != step.want {
					t.Fatalf("probe emitted %+v, want only %s", batch, step.want)
				}
				d.dispatchBatch(batch)
			}
			if restarts != 1 || hook.count(check) != wantOutage || hook.count("AUTO-RESTART") != 1 || hook.count("auto_response_paused") != 0 {
				t.Fatalf("restarts = %d, outage alerts = %d, restart alerts = %d, pauses = %d",
					restarts, hook.count(check), hook.count("AUTO-RESTART"), hook.count("auto_response_paused"))
			}
		})
	}
}

// A paused suspension still reports the compromise and revokes login standing.
// The response must say that no restriction took effect.
func requireDeferredIncident(t *testing.T, got []alert.Finding, mailbox string, wantPause int) {
	t.Helper()
	incidents := findingsOf(got, "email_mailbox_compromise")
	if len(got) != 1+wantPause || countCheck(got, "auto_response_paused") != wantPause ||
		len(incidents) != 1 || incidents[0].Severity != alert.Critical || incidents[0].Mailbox != mailbox ||
		!strings.Contains(incidents[0].Details, "Automatic mailbox changes are paused") {
		t.Fatalf("want confirmed incident and %d pause notice(s), got %+v", wantPause, got)
	}
}

func changeStandingRule(t *testing.T, d *Daemon, check, change string) func() {
	t.Helper()
	rules := checkWideSuppression(check)
	if change != "mute" {
		if err := d.store.SaveSuppressions(rules); err != nil {
			t.Fatal(err)
		}
		rules = nil
	}
	return func() {
		t.Helper()
		if change == "unreadable" {
			breakSuppressions(t, d)
		} else if err := d.store.SaveSuppressions(rules); err != nil {
			t.Fatal(err)
		}
	}
}

// File cleanup in the same batch can delay the standing decision.
func TestStandingUsesCurrentLoginRules(t *testing.T) {
	for _, change := range []string{"mute", "unmute", "unreadable"} {
		t.Run(change, func(t *testing.T) {
			d := newTestDaemon(t)
			d.cfg.AutoResponse.Enabled, d.cfg.AutoResponse.CleanHtaccess = true, true
			d.cfg.AutoResponse.DryRun = new(false)
			standingFor(d)
			f := compromiseOf("mail_account_compromised", "alice@example.com")
			update := changeStandingRule(t, d, f.Check, change)
			old := autoCleanHtaccess
			t.Cleanup(func() { autoCleanHtaccess = old })
			cleanup := alert.Finding{Check: "htaccess_security_disabled", FilePath: "/home/alice/public_html/.htaccess"}
			autoCleanHtaccess = func(_ *config.Config, batch []alert.Finding, mayChange func(alert.Finding) bool) []alert.Finding {
				if len(findingsOf(batch, cleanup.Check)) == 1 && mayChange(cleanup) {
					update()
				}
				return nil
			}
			d.dispatchBatch([]alert.Finding{cleanup, f})
			if change == "mute" {
				aliceKeepsStanding(t, d)
			} else {
				aliceLostStanding(t, d)
			}
		})
	}
}

// The mail server can take a minute to reply. The rule for the resulting
// incident can change independently of the rule for the original filter.
func TestStandingUsesCurrentIncidentRules(t *testing.T) {
	const incident = "email_mailbox_compromise"
	for _, change := range []string{"mute", "unmute", "unreadable"} {
		t.Run(change, func(t *testing.T) {
			evidenceCase(t)
			clock := &staticClock{t: standingBase}
			d := loginResponseDaemon(t, eximAutoHoldConfig(), newLoginStanding(clock.Now))
			f := exfilFinding(t, time.Now().Add(-time.Hour))
			earnStanding(t, d.loginStanding, standingIP, f.Mailbox)
			d.knownCustomers.NoteTrusted(standingIP, knownCustomerIMAP, f.Mailbox, time.Now(), syslogFed)
			mustStanding(t, d.knownCustomers, standingIP, f.Mailbox)
			observeMailboxSignal(d.cfg, f.Mailbox, newCountry("DE", time.Now()))
			update := changeStandingRule(t, d, incident, change)
			calls := stubMailboxActions(t, func(args []string) ([]byte, error) {
				if change == "mute" && uapiFn(args) == store.AppliedSuspendOutgoing {
					update()
				}
				return uapiOK()
			})
			respond := func(cfg *config.Config, findings []alert.Finding) []alert.Finding {
				got := mailFilterEvidence(cfg, findings)
				// An existing mute prevents both calls. Change the rule as
				// the incident returns, before the standing decision.
				if change != "mute" {
					update()
				}
				return got
			}
			report := onlyIncident(t, d.respondToMailEvidence(d.cfg, []alert.Finding{f}, respond))
			if change == "mute" {
				if !slices.Equal(uapiFns(*calls), []string{store.AppliedSuspendLogin, store.AppliedSuspendOutgoing}) || !strings.HasPrefix(report.Message, "Suspended") {
					t.Fatalf("mail calls = %v, want login and outgoing mail suspended: %+v", *calls, report)
				}
			} else if len(*calls) != 0 || !strings.Contains(report.Details, "suppression rule") {
				t.Fatalf("already muted incident = %+v, mail calls = %v", report, *calls)
			}
			if hasRow(d.loginStanding, standingIP, f.Mailbox) {
				t.Error("confirmed compromise kept mailbox login standing")
			}
			if change == "mute" {
				mustStanding(t, d.knownCustomers, standingIP, f.Mailbox)
			} else {
				noStanding(t, d.knownCustomers, standingIP)
			}
		})
	}
}

func TestDispatchedMailRulesWhileWaitingForLock(t *testing.T) {
	for _, kind := range []string{"login", "filter", "account"} {
		for _, change := range []string{"suppress", "unreadable"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				db, calls := evidenceCase(t)
				withCPanelUsers(t, "cpuser")
				holds := stubCPanelHold(t, true)
				d := suppressionTestDaemon(t, eximAutoHoldConfig(), nil)
				cfg := checks.ResponseConfig(d.cfg, d.store)
				f := stolenLogin("real@victim.example", alert.Critical)
				respond := stolenLoginResponses
				lock := evidenceAddressLock("cpanel", f.Mailbox)
				switch kind {
				case "filter":
					f = exfilFinding(t, time.Now())
					respond = mailFilterEvidence
				case "account":
					f = stolenLogin("cpuser", alert.Critical)
					f.BruteForced = true
					lock = "cpanel-account:cpuser"
				}
				done := make(chan []alert.Finding, 1)
				want := 0
				func() {
					unlock := lockMailResponse(lock)
					defer unlock()
					go func() { done <- d.respondToMailEvidence(cfg, []alert.Finding{f}, respond) }()
					waitMailLifecycle(t, lock, func() bool { return len(done) != 0 })
					if len(done) != 0 {
						t.Fatal("response returned before waiting for the mailbox lock")
					}
					if change == "unreadable" {
						breakSuppressions(t, d)
						want = 1
						return
					}
					rules := checkWideSuppression(f.Check)
					rules[0].PathPattern = f.FilePath
					if err := d.store.SaveSuppressions(rules); err != nil {
						t.Error(err)
					}
				}()
				got := <-done
				if len(got) != want || countCheck(got, "auto_response_paused") != want || len(*calls) != 0 || len(*holds) != 0 {
					t.Errorf("actions = %+v, mailbox calls = %d, holds = %v", got, len(*calls), *holds)
				}
				if e, err := db.GetMailboxEvidence(f.Mailbox); err != nil || len(e.Signals) != 0 || e.ReportedAt != nil {
					t.Errorf("queued finding left evidence: %+v, %v", e, err)
				}
			})
		}
	}
}

func TestDispatchedMailRulesDuringCPanelLookup(t *testing.T) {
	for _, change := range []string{"suppress", "unreadable", "after login"} {
		t.Run(change, func(t *testing.T) {
			db, _ := evidenceCase(t)
			d := suppressionTestDaemon(t, eximAutoHoldConfig(), nil)
			cfg := checks.ResponseConfig(d.cfg, d.store)
			f := exfilFinding(t, time.Now())
			d.knownCustomers.NoteTrusted("192.0.2.30", knownCustomerIMAP, f.Mailbox, time.Now(), syslogFed)
			mustStanding(t, d.knownCustomers, "192.0.2.30", f.Mailbox)
			observeMailboxSignal(cfg, f.Mailbox, newCountry("DE", time.Now()))
			var changes []string
			lookups := 0
			stubUAPI(t, func(args []string) ([]byte, error) {
				if uapiFn(args) == "list_pops_with_disk" {
					lookups++
					if lookups > 1 {
						return listPopsReply()
					}
					switch change {
					case "suppress":
						rules := checkWideSuppression(f.Check)
						rules[0].PathPattern = f.FilePath
						if err := d.store.SaveSuppressions(rules); err != nil {
							t.Fatal(err)
						}
					case "unreadable":
						breakSuppressions(t, d)
					}
					return listPopsReply()
				}
				changes = append(changes, uapiFn(args))
				if change == "after login" {
					breakSuppressions(t, d)
				}
				return uapiOK()
			})
			got := d.respondToMailEvidence(cfg, []alert.Finding{f}, mailFilterEvidence)
			noStanding(t, d.knownCustomers, "192.0.2.30")
			wantPause := 1
			if change == "suppress" {
				wantPause = 0
			}
			if lookups != 1 || countCheck(got, "auto_response_paused") != wantPause {
				t.Errorf("lookups = %d, responses = %+v", lookups, got)
			}
			if change == "after login" {
				row := onlySuspension(t, db)
				if !slices.Equal(changes, []string{store.AppliedSuspendLogin}) || !slices.Equal(row.Applied, changes) || countCheck(got, "email_mailbox_compromise") != 1 {
					t.Fatalf("partial response = %v, recorded = %v, findings = %+v", changes, row.Applied, got)
				}
				return
			}
			requireDeferredIncident(t, got, f.Mailbox, wantPause)
			if e, err := db.GetMailboxEvidence(f.Mailbox); err != nil || e.ReportedAt != nil || len(changes) != 0 {
				t.Fatalf("changes = %v, actions = %+v, reported = %v, err = %v", changes, got, e.ReportedAt, err)
			}
			if err := d.store.SaveSuppressions(nil); err != nil {
				t.Fatal(err)
			}
			got = d.respondToMailEvidence(cfg, []alert.Finding{f}, mailFilterEvidence)
			if lookups != 2 || !slices.Equal(changes, []string{store.AppliedSuspendLogin, store.AppliedSuspendOutgoing}) || countCheck(got, "email_mailbox_compromise") != 1 {
				t.Fatalf("after repair: changes = %v, actions = %+v", changes, got)
			}
		})
	}
}

// Sending evidence permits an account-wide fallback if both mailbox
// commands fail. It still belongs to the login that triggered the response.
func TestDispatchedMailRulesBeforeAccountFallback(t *testing.T) {
	db, _ := evidenceCase(t)
	d := suppressionTestDaemon(t, eximAutoHoldConfig(), nil)
	cfg := checks.ResponseConfig(d.cfg, d.store)
	f := stolenLogin("real@victim.example", alert.Critical)
	observeMailboxSignal(cfg, f.Mailbox, mailboxSignal{kind: signalBulkRecipients, at: time.Now()})
	holds := stubAccountHold(t, true)
	calls := stubMailboxActions(t, func(args []string) ([]byte, error) {
		if uapiFn(args) == store.AppliedSuspendOutgoing {
			breakSuppressions(t, d)
		}
		return uapiFailure("unavailable")
	})
	got := d.respondToMailEvidence(cfg, []alert.Finding{f}, stolenLoginResponses)
	requireDeferredIncident(t, got, f.Mailbox, 1)
	if len(*calls) != 2 || len(*holds) != 0 {
		t.Errorf("mailbox calls = %d, holds = %v, responses = %+v", len(*calls), *holds, got)
	}
	if rows, err := db.ListMailboxSuspensions(); err != nil || len(rows) != 0 {
		t.Errorf("unexpected suspension: %+v, %v", rows, err)
	}
}

type changingStalwartAccount struct {
	stalwartAPI
	change func(string)
}

func (s changingStalwartAccount) AccountByAddress(ctx context.Context, address string) (stalwartapi.Account, bool, error) {
	a, found, err := s.stalwartAPI.AccountByAddress(ctx, address)
	s.change("address")
	return a, found, err
}

func (s changingStalwartAccount) Account(ctx context.Context, id string) (stalwartapi.Account, bool, error) {
	a, found, err := s.stalwartAPI.Account(ctx, id)
	s.change("account")
	return a, found, err
}

func TestDispatchedMailRulesDuringStalwartLookup(t *testing.T) {
	for _, step := range []string{"address", "account"} {
		t.Run(step, func(t *testing.T) {
			db := withMailboxStore(t)
			cfg := eximAutoHoldConfig()
			d := suppressionTestDaemon(t, cfg, nil)
			f := stolenLogin("user@example.com", alert.Critical)
			f.BruteForced = true
			server := &fakeStalwart{accounts: []stalwartapi.Account{{ID: "c", Email: f.Mailbox}}}
			stalwartHost(t, func() *config.Config { return cfg }, server)
			withMailBackendHost(t, true)
			var lastLookup string
			stalwartClient = func(*config.Config) (stalwartAPI, error) {
				return changingStalwartAccount{server, func(lookup string) {
					lastLookup = lookup
					if lookup == step {
						breakSuppressions(t, d)
					}
				}}, nil
			}
			got := d.respondToMailEvidence(checks.ResponseConfig(cfg, d.store), []alert.Finding{f}, stolenLoginResponses)
			requireDeferredIncident(t, got, f.Mailbox, 1)
			if lastLookup != step || len(server.disabled) != 0 {
				t.Errorf("last lookup = %s, disabled = %v, actions = %+v", lastLookup, server.disabled, got)
			}
			if e, err := db.GetMailboxEvidence(f.Mailbox); err != nil || e.ReportedAt != nil {
				t.Errorf("reported = %v, err = %v", e.ReportedAt, err)
			}
		})
	}
}
