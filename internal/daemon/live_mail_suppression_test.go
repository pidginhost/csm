package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/stalwartapi"
	"github.com/pidginhost/csm/internal/stalwartlog"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

const mutedMailbox = "real@victim.example"

// liveMailCases stand for the detectors that stop mail before their finding
// reaches the dispatcher.
var liveMailCases = []struct {
	check  string
	act    func(cfg *config.Config, at time.Time)
	domain bool
}{
	{check: "email_compromised_account", act: func(cfg *config.Config, at time.Time) {
		respondToMailboxCompromise(cfg, mutedMailbox, "email_compromised_account", "test", at)
	}},
	{check: "email_cloud_relay_abuse", act: func(cfg *config.Config, at time.Time) {
		handleCloudRelayCredentialAbuse(cfg, mutedMailbox, at)
	}},
	{check: "email_spam_outbreak", domain: true, act: func(cfg *config.Config, _ time.Time) {
		maybeHoldOutgoingMail(cfg, "victim.example")
	}},
	{check: "email_mailbox_compromise", act: func(cfg *config.Config, at time.Time) {
		observeMailboxSignal(cfg, mutedMailbox, newCountry("DE", at.Add(-time.Minute)))
		observeMailboxSignal(cfg, mutedMailbox, mailboxSignal{kind: signalForgedSender, key: "other.example", at: at, detail: "sent as x@other.example"})
	}},
}

func TestLiveMailResponseFollowsSuppressions(t *testing.T) {
	for _, tc := range liveMailCases {
		for _, rule := range []struct {
			name, pattern string
			acts          bool
		}{
			{"no rule", "-", true},
			{"mailbox", mutedMailbox, tc.domain},
			{"domain", "victim.example", false},
			{"other mailbox", "other@victim.example", true},
			{"other domain", "example.com", true},
			{"mailbox glob", "*@victim.example", tc.domain},
			{"lone star", "*", true},
			{"whole check", "", false},
			{"unreadable", "{", true},
		} {
			t.Run(tc.check+"/"+rule.name, func(t *testing.T) {
				_, calls := evidenceCase(t)
				holds := stubAccountHold(t, true)
				cfg := eximAutoHoldConfig()
				d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
				switch rule.pattern {
				case "-":
				case "{":
					if err := os.WriteFile(filepath.Join(d.store.Directory(), "suppressions.json"), []byte("{"), 0o600); err != nil {
						t.Fatal(err)
					}
				default:
					if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: tc.check, PathPattern: rule.pattern}}); err != nil {
						t.Fatal(err)
					}
				}
				tc.act(cfg, time.Now())
				if acted := len(*calls)+len(*holds) > 0; acted != rule.acts {
					t.Fatalf("mail calls = %v, holds = %v, want a response: %t", *calls, *holds, rule.acts)
				}
			})
		}
	}
}

// A mute stops the mail change only. The incident is still raised, once, and
// deleting the rule lets the next abuse suspend the mailbox.
func TestMutedMailboxIncident(t *testing.T) {
	_, calls := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	clock := &staticClock{t: standingBase}
	standing := newLoginStanding(clock.Now)
	d := loginResponseDaemon(t, cfg, standing)
	earnStanding(t, standing, standingIP, mutedMailbox)
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: "email_mailbox_compromise", PathPattern: mutedMailbox}}); err != nil {
		t.Fatal(err)
	}
	send := func(at time.Time) []string {
		var out []string
		for _, f := range observeMailboxSignal(cfg, mutedMailbox, mailboxSignal{kind: signalForgedSender, key: "other.example", at: at, detail: "sent as x@other.example"}) {
			out = append(out, f.Message+" "+f.Details)
		}
		return out
	}
	now := time.Now()
	observeMailboxSignal(cfg, mutedMailbox, newCountry("DE", now.Add(-time.Minute)))
	got := send(now.Add(-3 * time.Second))
	if len(got) != 1 || !strings.HasPrefix(got[0], "Would suspend") || !strings.Contains(got[0], "suppression rule") {
		t.Fatalf("muted incident = %q", got)
	}
	if hasRow(standing, standingIP, mutedMailbox) {
		t.Error("muted compromise kept login standing")
	}
	if got := send(now.Add(-2 * time.Second)); len(got) != 0 {
		t.Fatalf("every later send repeats the incident: %q", got)
	}
	if len(*calls) != 0 {
		t.Fatalf("muted mailbox changed: %v", *calls)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	if got := send(now.Add(-time.Second)); len(got) != 1 || !strings.HasPrefix(got[0], "Suspended") || len(*calls) != 2 {
		t.Fatalf("after the rule was deleted: findings = %q, calls = %v", got, *calls)
	}
}

// The mail server can take a minute per call.
func TestLiveMailRuleSavedDuringResponse(t *testing.T) {
	evidenceCase(t)
	cfg := eximAutoHoldConfig()
	d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	calls := stubMailboxActions(t, func(args []string) ([]byte, error) {
		if err := d.store.SaveSuppressions(checkWideSuppression("email_compromised_account")); err != nil {
			t.Error(err)
		}
		return uapiOK()
	})
	respondToMailboxCompromise(cfg, mutedMailbox, "email_compromised_account", "test", time.Now())
	if len(*calls) != 1 || uapiFn((*calls)[0]) != store.AppliedSuspendLogin {
		t.Fatalf("mail calls = %v, want only the login suspension", *calls)
	}
}

func TestMutedIncidentKeepsItsFirstReport(t *testing.T) {
	db, calls := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	clock := &staticClock{t: standingBase}
	standing := newLoginStanding(clock.Now)
	d := loginResponseDaemon(t, cfg, standing)
	if err := d.store.SaveSuppressions(checkWideSuppression("email_mailbox_compromise")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	observeMailboxSignal(cfg, mutedMailbox, newCountry("DE", now.Add(-time.Hour)))
	send := mailboxSignal{kind: signalBulkRecipients, at: now}
	onlyIncident(t, observeMailboxSignal(cfg, mutedMailbox, send))
	first, err := db.GetMailboxEvidence(mutedMailbox)
	if err != nil || first.ReportedAt == nil || first.SendingHandled {
		t.Fatalf("first report = %+v, %v", first, err)
	}
	earnStanding(t, standing, standingIP, mutedMailbox)
	if got := observeMailboxSignal(cfg, mutedMailbox, send); len(got) != 0 || !hasRow(standing, standingIP, mutedMailbox) {
		t.Errorf("repeated send raised another incident or revoked fresh standing: %+v", got)
	}
	repeat, err := db.GetMailboxEvidence(mutedMailbox)
	if err != nil || repeat.ReportedAt == nil || !repeat.ReportedAt.Equal(*first.ReportedAt) || repeat.SendingHandled {
		t.Errorf("repeat changed the report: %+v, %v", repeat, err)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	if got := observeMailboxSignal(cfg, mutedMailbox, newCountry("DE", now)); len(got) != 0 || len(*calls) != 0 {
		t.Errorf("a login reused a muted send: %+v, calls = %v", got, *calls)
	}
	onlyIncident(t, observeMailboxSignal(cfg, mutedMailbox, send))
	if len(*calls) != 2 {
		t.Fatalf("new sending evidence did not suspend the mailbox: %v", *calls)
	}
}

func TestIncidentMutedDuringMailboxLookup(t *testing.T) {
	db, _ := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	lookups := 0
	calls := stubUAPI(t, func(args []string) ([]byte, error) {
		if uapiFn(args) == "list_pops_with_disk" {
			lookups++
			if lookups == 1 {
				if err := d.store.SaveSuppressions(checkWideSuppression("email_mailbox_compromise")); err != nil {
					t.Fatal(err)
				}
			}
			return listPopsReply()
		}
		return uapiOK()
	})
	observeMailboxSignal(cfg, mutedMailbox, newCountry("DE", time.Now()))
	send := mailboxSignal{kind: signalForgedSender, at: time.Now()}
	f := onlyIncident(t, observeMailboxSignal(cfg, mutedMailbox, send))
	if !strings.HasPrefix(f.Message, "Would suspend") || !strings.Contains(f.Details, "suppression rule") {
		t.Errorf("incident = %+v", f)
	}
	e, err := db.GetMailboxEvidence(mutedMailbox)
	if err != nil || e.ReportedAt == nil || e.SendingHandled {
		t.Errorf("incident was not marked reported: %+v, %v", e, err)
	}
	if got := observeMailboxSignal(cfg, mutedMailbox, send); len(got) != 0 || !slices.Equal(uapiFns(*calls), []string{"list_pops_with_disk"}) {
		t.Fatalf("muted repeat = %+v, calls = %v", got, *calls)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	f = onlyIncident(t, observeMailboxSignal(cfg, mutedMailbox, send))
	if !strings.HasPrefix(f.Message, "Suspended") || !slices.Equal(uapiFns(*calls), []string{"list_pops_with_disk", "list_pops_with_disk", store.AppliedSuspendLogin, store.AppliedSuspendOutgoing}) {
		t.Fatalf("after unmute: incident = %+v, calls = %v", f, *calls)
	}
}

func TestMutedSendResumesDuringAlertCooldown(t *testing.T) {
	for _, check := range []string{"email_cloud_relay_abuse", "email_compromised_account"} {
		t.Run(check, func(t *testing.T) {
			resetSenderProfileState()
			resetCloudRelayState()
			resetEmailRateState()
			t.Cleanup(resetSenderProfileState)
			t.Cleanup(resetCloudRelayState)
			t.Cleanup(resetEmailRateState)
			db, calls := evidenceCase(t)
			cfg := eximAutoHoldConfig()
			clock := &staticClock{t: standingBase}
			d := loginResponseDaemon(t, cfg, newLoginStanding(clock.Now))
			earnStanding(t, d.loginStanding, standingIP, mutedMailbox)
			if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: check, PathPattern: mutedMailbox}}); err != nil {
				t.Fatal(err)
			}
			ptr := "node.googleusercontent.com"
			countries := map[string]string{}
			if check == "email_compromised_account" {
				ptr = "mail.example.net"
				countries = map[string]string{"203.0.113.1": "DE", "203.0.113.2": "FR", "203.0.113.3": "BR"}
			}
			stubGeo(t, countries)
			send := func(ip string) []alert.Finding {
				line := stampedAs(gceSendLine(mutedMailbox, ptr, ip), time.Now().Format(time.DateTime))
				return findingsOf(parseEximLogLine(line, cfg), check)
			}
			var reports []alert.Finding
			for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.3"} {
				reports = append(reports, send(ip)...)
			}
			if len(reports) != 1 || reports[0].Severity != alert.Critical || len(*calls) != 0 {
				t.Fatalf("muted reports = %+v, calls = %v", reports, *calls)
			}
			marked := func() time.Time {
				emailRateSuppressed.mu.Lock()
				defer emailRateSuppressed.mu.Unlock()
				return emailRateSuppressed.domains["victim.example"]
			}
			first := marked()
			if first.IsZero() || hasRow(d.loginStanding, standingIP, mutedMailbox) {
				t.Fatal("muted detection did not update rate correlation and login standing")
			}
			earnStanding(t, d.loginStanding, standingIP, mutedMailbox)
			if err := d.store.SaveSuppressions(nil); err != nil {
				t.Fatal(err)
			}
			if got := send("203.0.113.3"); len(got) != 0 || len(*calls) != 2 {
				t.Fatalf("after unmute: reports = %+v, calls = %v", got, *calls)
			}
			if row := onlySuspension(t, db); row.Check != check || row.Subject != mutedMailbox {
				t.Fatalf("wrong suspension: %+v", row)
			}
			if got := send("203.0.113.3"); len(got) != 0 || len(*calls) != 2 {
				t.Fatalf("repeated after unmute: reports = %+v, calls = %v", got, *calls)
			}
			if !marked().Equal(first) || !hasRow(d.loginStanding, standingIP, mutedMailbox) {
				t.Fatal("the mail response repeated the detection's rate or standing changes")
			}
		})
	}
}

// Two log readers can observe the same qualifying burst before either has
// reached the mail server. Only one should resume the muted response.
func TestMutedCloudRelayRequiresCurrentAbuseAndResumesOnce(t *testing.T) {
	resetCloudRelayState()
	resetEmailRateState()
	t.Cleanup(resetCloudRelayState)
	t.Cleanup(resetEmailRateState)
	_, calls := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	if err := d.store.SaveSuppressions(checkWideSuppression("email_cloud_relay_abuse")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	observe := func(ip string, at time.Time) sendDetection {
		return cloudRelayObserve(cfg, mutedMailbox, ip, "node.googleusercontent.com", at)
	}
	then := now.Add(-cloudRelayWindow_)
	observe("203.0.113.1", then)
	observe("203.0.113.2", then)
	fired := now.Add(-time.Minute)
	first := observe("203.0.113.3", fired)
	if len(first.findings) != 1 || first.respond(cfg, fired) || len(*calls) != 0 {
		t.Fatalf("muted burst = %+v, calls = %v", first.findings, *calls)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	// The first two sends have expired, but the report is still recent.
	if quiet := observe("203.0.113.4", now); len(quiet.findings) != 0 || quiet.respond(cfg, now) || len(*calls) != 0 {
		t.Fatalf("expired sends caused a response: %+v, calls = %v", quiet.findings, *calls)
	}
	start, done := make(chan struct{}), make(chan bool, 2)
	for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
		retry := observe(ip, now)
		if len(retry.findings) != 0 {
			t.Errorf("repeated the alert during cooldown: %+v", retry.findings)
		}
		go func() {
			<-start
			done <- retry.respond(cfg, now)
		}()
	}
	close(start)
	if a, b := <-done, <-done; a == b || !slices.Equal(uapiFns(*calls), []string{store.AppliedSuspendLogin, store.AppliedSuspendOutgoing}) {
		t.Fatalf("resume results = %t and %t, calls = %v", a, b, *calls)
	}
}

// Owner lookup runs after detection and can outlast an operator's release.
func TestCloudRelayReleaseDuringOwnerLookup(t *testing.T) {
	resetCloudRelayState()
	resetSenderProfileState()
	resetEmailRateState()
	t.Cleanup(resetCloudRelayState)
	t.Cleanup(resetSenderProfileState)
	t.Cleanup(resetEmailRateState)
	db, calls := evidenceCase(t)
	cfg := cloudRelayTestConfig()
	cfg.AutoResponse = eximAutoHoldConfig().AutoResponse
	loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	stubGeo(t, nil)
	const ptr = "node.googleusercontent.com"
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		cloudRelayObserve(cfg, mutedMailbox, ip, ptr, time.Now())
	}
	var released time.Time
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		if released.IsZero() {
			released = time.Now()
			row := cpanelRow(mutedMailbox, store.AppliedSuspendLogin)
			row.ReleasedAt = &released
			putRows(t, db, row)
		}
		return "cpuser", domain == "victim.example"
	}))
	line := stampedAs(gceSendLine(mutedMailbox, ptr, "203.0.113.3"), time.Now().Format(time.DateTime))
	got := findingsOf(parseEximLogLine(line, cfg), "email_cloud_relay_abuse")
	if len(got) != 1 || !got[0].Timestamp.Before(released) || len(*calls) != 0 || onlySuspension(t, db).ReleasedAt == nil {
		t.Fatalf("release during owner lookup: findings=%+v released=%v calls=%v", got, released, *calls)
	}
}

func TestResumingLoginOnlySuspensionKeepsExternalOutgoingHold(t *testing.T) {
	db, _ := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	initial := cpanelRow(mutedMailbox, store.AppliedSuspendLogin)
	initial.OutgoingPending = true
	putRows(t, db, initial)
	stubUAPI(t, func(args []string) ([]byte, error) {
		if uapiFn(args) != "list_pops_with_disk" {
			t.Errorf("unexpected mailbox change: %v", args)
		}
		return listPopsReply(`{"email":"real@victim.example","suspended_login":1,"suspended_outgoing":1}`)
	})
	result := compromiseResponse(cfg, sendingCompromise(mutedMailbox, time.Now()))
	row := onlySuspension(t, db)
	if !result.stopped || result.changed || result.err != nil || !row.SuspendedAt.Equal(initial.SuspendedAt) || !slices.Equal(row.Applied, initial.Applied) {
		t.Fatalf("renewed a partial suspension despite an external outgoing hold: result=%+v record=%+v", result, row)
	}
}

func TestInterruptedMailboxSuspensionSurvivesOutgoingError(t *testing.T) {
	db, _ := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	initial := cpanelRow(mutedMailbox, store.AppliedSuspendLogin)
	initial.OutgoingPending = true
	putRows(t, db, initial)
	reported := time.Now().Add(-time.Minute)
	if _, err := db.UpdateMailboxEvidence(mutedMailbox, func(e *store.MailboxEvidence) {
		recordMailboxSignal(e, newCountry("DE", reported))
		recordMailboxSignal(e, mailboxSignal{kind: signalForgedSender, at: reported})
		e.ReportedAt = &reported
	}); err != nil {
		t.Fatal(err)
	}
	var attempts int
	stubUAPI(t, func(args []string) ([]byte, error) {
		switch uapiFn(args) {
		case "list_pops_with_disk":
			return listPopsReply(`{"email":"real@victim.example","suspended_login":1,"suspended_outgoing":0}`)
		case store.AppliedSuspendOutgoing:
			attempts++
			if attempts == 1 {
				return uapiFailure("temporarily unavailable")
			}
		default:
			t.Errorf("unexpected mailbox change: %v", args)
		}
		return uapiOK()
	})
	send := func() []alert.Finding {
		return observeMailboxSignal(cfg, mutedMailbox, mailboxSignal{kind: signalForgedSender, at: time.Now()})
	}
	if got := send(); len(got) != 0 || attempts != 1 {
		t.Fatalf("repeated incident on a failed outgoing suspension: %+v, attempts = %d", got, attempts)
	}
	e, err := db.GetMailboxEvidence(mutedMailbox)
	if err != nil || e.SendingHandled || e.ReportedAt == nil || !e.ReportedAt.Equal(reported) {
		t.Errorf("outgoing failure closed or repeated the incident: %+v, %v", e, err)
	}
	f := onlyIncident(t, send())
	row := onlySuspension(t, db)
	if !strings.HasPrefix(f.Message, "Suspended") || attempts != 2 || row.OutgoingPending || !slices.Equal(row.Applied, []string{store.AppliedSuspendLogin, store.AppliedSuspendOutgoing}) {
		t.Errorf("after recovery: incident = %+v, attempts = %d, record = %+v", f, attempts, row)
	}
}

func TestReleaseCancelsInterruptedMailboxSuspension(t *testing.T) {
	for _, actor := range []string{"operator", releasedOutsideCSM} {
		t.Run(actor, func(t *testing.T) {
			db, calls := evidenceCase(t)
			row := cpanelRow(mutedMailbox, store.AppliedSuspendLogin)
			row.OutgoingPending = true
			putRows(t, db, row)
			var changes []string
			if actor == "operator" {
				if err := releaseMailboxSuspension(row.ID, actor, false); err != nil {
					t.Fatal(err)
				}
				changes = []string{"unsuspend_login"}
			}
			listed, err := listMailboxSuspensions()
			if err != nil || len(listed) != 1 || listed[0].ReleasedAt == nil || listed[0].ReleasedBy != actor || listed[0].OutgoingPending {
				t.Errorf("released status = %+v, %v", listed, err)
			}
			saved := onlySuspension(t, db)
			if saved.ReleasedAt == nil || saved.OutgoingPending || !slices.Equal(uapiFns(*calls), changes) {
				t.Errorf("released record = %+v, changes = %v", saved, *calls)
			}
		})
	}
}

func TestMutedStalwartSendResumesDuringAlertCooldown(t *testing.T) {
	resetStalwartSendState(t)
	db := withMailboxStore(t)
	cfg := stalwartSendConfig()
	cfg.AutoResponse = eximAutoHoldConfig().AutoResponse
	d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	ports, err := stalwartlog.ParsePorts(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.stalwart = newStalwartState(ports, time.Now())
	server := &fakeStalwart{accounts: []stalwartapi.Account{{ID: "c", Email: mutedMailbox}}}
	stalwartHost(t, d.currentCfg, server)
	withMailBackendHost(t, true)
	const check = "email_compromised_account"
	if err := d.store.SaveSuppressions(checkWideSuppression(check)); err != nil {
		t.Fatal(err)
	}
	report := stalwartCompromisedSends(t, d, mutedMailbox)
	if report[0].Context == stalwartSuspendedContext || len(server.disabled) != 0 {
		t.Fatalf("muted send triggered a suspension: %+v, disabled = %v", report, server.disabled)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	send := stalwartLoginAndSend(587, "203.0.113.46", mutedMailbox, mutedMailbox, "a@example.org")
	for range 2 {
		if got := findingsOf(feedStalwart(d, send...), check); len(got) != 0 || !slices.Equal(server.disabled, []string{"c"}) {
			t.Fatalf("after unmute: reports = %+v, disabled = %v", got, server.disabled)
		}
	}
	if row := onlySuspension(t, db); row.Check != check || row.Ref != "c" {
		t.Fatalf("wrong suspension: %+v", row)
	}
}

func TestIncidentMutedBetweenMailboxChanges(t *testing.T) {
	db, _ := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	var changes []string
	stubUAPI(t, func(args []string) ([]byte, error) {
		fn := uapiFn(args)
		switch fn {
		case "list_pops_with_disk":
			if len(changes) == 0 {
				return listPopsReply()
			}
			return listPopsReply(`{"email":"real@victim.example","suspended_login":1,"suspended_outgoing":0}`)
		case store.AppliedSuspendLogin:
			if err := d.store.SaveSuppressions(checkWideSuppression("email_mailbox_compromise")); err != nil {
				t.Fatal(err)
			}
		}
		changes = append(changes, fn)
		return uapiOK()
	})
	observeMailboxSignal(cfg, mutedMailbox, newCountry("DE", time.Now()))
	send := mailboxSignal{kind: signalForgedSender, at: time.Now()}
	first := onlyIncident(t, observeMailboxSignal(cfg, mutedMailbox, send))
	row := onlySuspension(t, db)
	if !strings.Contains(first.Details, "Only logins") || !slices.Equal(changes, []string{store.AppliedSuspendLogin}) || !slices.Equal(row.Applied, changes) || !row.OutgoingPending {
		t.Fatalf("partial suspension = %+v, changes = %v", first, changes)
	}
	if got := observeMailboxSignal(cfg, mutedMailbox, send); len(got) != 0 || len(changes) != 1 {
		t.Fatalf("muted repeat = %+v, changes = %v", got, changes)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	again := onlyIncident(t, observeMailboxSignal(cfg, mutedMailbox, send))
	row = onlySuspension(t, db)
	if !strings.Contains(again.Details, "Logins and outgoing mail are stopped") || !slices.Equal(changes, []string{store.AppliedSuspendLogin, store.AppliedSuspendOutgoing}) || !slices.Equal(row.Applied, changes) || row.OutgoingPending {
		t.Fatalf("resumed suspension = %+v, changes = %v", again, changes)
	}
}

// A guessed password needs no sending abuse. Once the rule is gone, the next
// login must suspend the mailbox even though the muted incident was reported.
func TestUnmutedGuessedLoginSuspends(t *testing.T) {
	_, calls := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	d := loginResponseDaemon(t, cfg, newLoginStanding(time.Now))
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{Check: "email_mailbox_compromise", PathPattern: mutedMailbox}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	login := func(at time.Time) int {
		return len(observeMailboxSignal(cfg, mutedMailbox, mailboxSignal{kind: signalBruteCrack, key: "203.0.113.7", at: at, detail: "login from 203.0.113.7 after brute-force failures"}))
	}
	if first, second := login(now.Add(-3*time.Second)), login(now.Add(-2*time.Second)); first != 1 || second != 0 || len(*calls) != 0 {
		t.Fatalf("muted logins raised %d and %d incidents with calls %v, want 1, 0 and none", first, second, *calls)
	}
	if err := d.store.SaveSuppressions(nil); err != nil {
		t.Fatal(err)
	}
	if got := login(now.Add(-time.Second)); got != 1 || len(*calls) != 2 {
		t.Fatalf("after the rule was deleted: %d incidents, calls = %v", got, *calls)
	}
}
