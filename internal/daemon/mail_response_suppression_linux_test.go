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
	"github.com/pidginhost/csm/internal/stalwartapi"
	"github.com/pidginhost/csm/internal/store"
)

// Once the evidence confirms a compromise it still revokes standing.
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
