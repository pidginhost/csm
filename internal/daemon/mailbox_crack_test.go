package daemon

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// A crack, a login after failed logins, is one sign in the mailbox's
// evidence ledger. Alone it never suspends: an owner who mistypes a password
// twice produces the same pattern.
func TestCrackAloneRecordsEvidence(t *testing.T) {
	db, calls := evidenceCase(t)
	if got := stolenLoginResponses(eximAutoHoldConfig(), []alert.Finding{stolenLogin("real@victim.example", alert.Critical)}); len(got) != 0 {
		t.Fatalf("findings = %+v; a crack alone must not reach an incident", got)
	}
	if len(*calls) != 0 {
		t.Fatalf("uapi calls = %v; a crack alone suspended the mailbox", *calls)
	}
	e, err := db.GetMailboxEvidence("real@victim.example")
	if err != nil || len(e.Signals) != 1 || e.Signals[0].Kind != signalCrack || mailboxEvidenceScore(e) != 2 {
		t.Fatalf("evidence = %+v (err %v), want one crack sign worth 2", e, err)
	}
}

// With one more sign the evidence incident suspends the mailbox, whichever
// sign comes first.
func TestCrackWithAnotherSignSuspends(t *testing.T) {
	for _, crackFirst := range []bool{true, false} {
		t.Run(fmt.Sprint("crack first ", crackFirst), func(t *testing.T) {
			db, calls := evidenceCase(t)
			cfg := eximAutoHoldConfig()
			crack := func() []alert.Finding {
				return stolenLoginResponses(cfg, []alert.Finding{stolenLogin("real@victim.example", alert.Critical)})
			}
			country := func() []alert.Finding {
				return observeMailboxSignal(cfg, "real@victim.example", newCountry("RU", time.Now()))
			}
			first, second := country, crack
			if crackFirst {
				first, second = crack, country
			}
			if got := first(); len(got) != 0 {
				t.Fatalf("the first sign reported %+v", got)
			}
			f := onlyIncident(t, second())
			if !strings.HasPrefix(f.Message, "Suspended mailbox real@victim.example") || !strings.Contains(f.Message, "scored 4") ||
				!strings.Contains(f.Details, "login from 203.0.113.7 after failed logins") {
				t.Fatalf("incident = %+v", f)
			}
			if !reflect.DeepEqual(*calls, [][]string{uapiArgs("suspend_login"), uapiArgs("suspend_outgoing")}) {
				t.Fatalf("uapi calls = %v", *calls)
			}
			if row := onlySuspension(t, db); row.Check != "email_mailbox_compromise" {
				t.Fatalf("row = %+v", row)
			}
		})
	}
}

func loginResponseDaemon(t *testing.T, cfg *config.Config, s *loginStanding) *Daemon {
	t.Helper()
	resetIncidentForTest()
	t.Cleanup(resetIncidentForTest)
	prev := mailboxResponseStanding.Load()
	t.Cleanup(func() { mailboxResponseStanding.Store(prev) })
	d := suppressionTestDaemon(t, cfg, nil)
	cfg.StatePath = d.store.Directory()
	d.loginStanding = s
	d.mailAuthTracker.SetLoginStanding(s)
	d.smtpAuthTracker.SetLoginStanding(s)
	mailboxResponseStanding.Store(s)
	return d
}

// A crack withdraws the mailbox's login standing when its finding is handled,
// whoever raised it: the address that cracked it may have earned standing.
func TestCrackRevokesMailboxStanding(t *testing.T) {
	evidenceCase(t)
	clock := &staticClock{t: standingBase}
	s := newLoginStanding(clock.Now)
	earnStanding(t, s, standingIP, "real@victim.example")
	earnStanding(t, s, standingIP, "other@victim.example")
	d := loginResponseDaemon(t, eximAutoHoldConfig(), s)
	d.dispatchBatch([]alert.Finding{stolenLogin("real@victim.example", alert.Critical)})
	if hasRow(s, standingIP, "real@victim.example") || !hasRow(s, standingIP, "other@victim.example") {
		t.Fatal("the crack did not withdraw exactly the cracked mailbox's standing")
	}
}

// Buffered logins retain their event time so expired or released evidence
// cannot combine with a current sign to suspend the mailbox.
func TestCrackEvidenceUsesLoginTime(t *testing.T) {
	for _, name := range []string{"recent", "expired", "cleared"} {
		t.Run(name, func(t *testing.T) {
			db, calls := evidenceCase(t)
			cfg := eximAutoHoldConfig()
			now := time.Now().UTC().Truncate(time.Second)
			at := now.Add(-2 * time.Hour)
			if name == "expired" {
				at = now.Add(-mailboxEvidenceTTL - time.Hour)
			}
			if name == "cleared" {
				if _, err := db.UpdateMailboxEvidence("real@victim.example", func(e *store.MailboxEvidence) {
					e.ClearedAt = now.Add(-time.Hour)
				}); err != nil {
					t.Fatal(err)
				}
			}
			observeMailboxSignal(cfg, "real@victim.example", newCountry("RU", now))
			tr := newTestMailTracker(t, &staticClock{t: now})
			for i := 0; i < 2; i++ {
				tr.Record("203.0.113.7", "real@victim.example")
			}
			findings := tr.recordSuccessAt("203.0.113.7", "real@victim.example", at, knownCustomerIMAP, true)
			f := onlyCheck(t, findings, "mail_account_compromised")
			if !subThresholdCrack(&f) || !f.Timestamp.Equal(at) {
				t.Errorf("crack = %+v, want a crack sign at the logged time %s", f, at)
			}
			got := stolenLoginResponses(cfg, findings)
			e, err := db.GetMailboxEvidence("real@victim.example")
			if err != nil {
				t.Fatal(err)
			}
			if name != "recent" {
				if len(got) != 0 || len(*calls) != 0 || len(e.Signals) != 1 || e.Signals[0].Kind != signalNewCountry {
					t.Fatalf("old login acted as fresh evidence: findings=%+v calls=%v ledger=%+v", got, *calls, e)
				}
				return
			}
			onlyIncident(t, got)
			if len(*calls) != 2 || len(e.Signals) != 2 || e.Signals[1].Kind != signalCrack ||
				!e.Signals[1].First.Equal(at) || !e.Signals[1].Last.Equal(at) {
				t.Fatalf("recent login lost its time or response: calls=%v ledger=%+v", *calls, e)
			}
		})
	}
}

// A spray verdict can replace the short-window crack or arrive from SMTP.
// Neither source may refresh an expired login when it enters the ledger.
func TestCrackSprayEvidenceUsesLoginTime(t *testing.T) {
	for _, smtp := range []bool{false, true} {
		t.Run(fmt.Sprint("smtp=", smtp), func(t *testing.T) {
			db, calls := evidenceCase(t)
			cfg := eximAutoHoldConfig()
			now := time.Now().UTC().Truncate(time.Second)
			at := now.Add(-mailboxEvidenceTTL - time.Hour)
			clock := &staticClock{t: now}
			spray := newMailSpray(sprayConfig{
				Mode: sprayEnforce, Window: 7 * 24 * time.Hour, TrustAge: 10 * time.Minute,
				Suppression: time.Hour, MaxIPs: 20000, MissingNetworks: 2, BlockTTL: time.Hour,
			}, clock.Now)
			spray.Failure("192.0.2.1", "missing@victim.example", mailboxMissing)
			spray.Failure("203.0.113.7", "missing@victim.example", mailboxMissing)
			var findings []alert.Finding
			if smtp {
				tr := newTestTracker(t, clock)
				tr.SetSpray(spray)
				findings = tr.recordSuccessAt("203.0.113.7", "real@victim.example", at, serviceLog, true)
			} else {
				tr := newTestMailTracker(t, clock)
				tr.SetSpray(spray)
				for i := 0; i < 2; i++ {
					tr.Record("203.0.113.7", "real@victim.example")
				}
				findings = tr.recordSuccessAt("203.0.113.7", "real@victim.example", at, knownCustomerIMAP, true)
			}
			f := onlyCheck(t, findings, "mail_account_compromised")
			if f.Severity != alert.Critical || f.BlockTTL != time.Hour || !f.Timestamp.Equal(at) {
				t.Errorf("spray compromise = %+v, want Critical with spray block duration at %s", f, at)
			}
			observeMailboxSignal(cfg, "real@victim.example", newCountry("RU", now))
			got := stolenLoginResponses(cfg, findings)
			e, err := db.GetMailboxEvidence("real@victim.example")
			if err != nil || len(got) != 0 || len(*calls) != 0 || len(e.Signals) != 1 || e.Signals[0].Kind != signalNewCountry {
				t.Fatalf("expired spray login acted: findings=%+v calls=%v ledger=%+v err=%v", got, *calls, e, err)
			}
		})
	}
}

// The backend's account and its fallback lookup must survive an unavailable
// or stale generic owner cache. The claim still names only the mailbox.
func TestCrackIncidentPreservesResponseOwner(t *testing.T) {
	for _, owner := range []string{"", "oldowner"} {
		for _, mode := range []string{"live", "failed", "dry-run"} {
			t.Run(owner+"/"+mode, func(t *testing.T) {
				evidenceCase(t)
				t.Cleanup(checks.SetAccountOwnerLookupForTest(func(string) (string, bool) {
					return owner, owner != ""
				}))
				cfg := eximAutoHoldConfig()
				switch mode {
				case "dry-run":
					cfg = dryRunConfig()
				case "failed":
					stubMailboxActions(t, func([]string) ([]byte, error) { return uapiFailure("denied") })
				}
				observeMailboxSignal(cfg, "real@victim.example", newCountry("RU", time.Now()))
				f := onlyIncident(t, stolenLoginResponses(cfg, []alert.Finding{stolenLogin("real@victim.example", alert.Critical)}))
				if f.TenantID != "cpuser" {
					t.Errorf("tenant = %q, want the response owner cpuser", f.TenantID)
				}
				if !reflect.DeepEqual(f.Claims, []admission.Claim{{Kind: admission.ClaimMailbox, Value: "real@victim.example"}}) {
					t.Errorf("claims = %+v, want only the authenticated mailbox", f.Claims)
				}
			})
		}
	}
}

// A crack that followed at least the brute-force threshold of failures is
// guessing, not a typo: it suspends the mailbox on its own.
func TestBruteForceCrackSuspendsAlone(t *testing.T) {
	db, calls := evidenceCase(t)
	f := stolenLogin("real@victim.example", alert.Critical)
	f.BruteForced = true
	inc := onlyIncident(t, stolenLoginResponses(eximAutoHoldConfig(), []alert.Finding{f}))
	if !strings.HasPrefix(inc.Message, "Suspended mailbox real@victim.example") || !strings.Contains(inc.Details, "brute-force") {
		t.Fatalf("incident = %+v", inc)
	}
	if !reflect.DeepEqual(*calls, [][]string{uapiArgs("suspend_login"), uapiArgs("suspend_outgoing")}) {
		t.Fatalf("uapi calls = %v", *calls)
	}
	if row := onlySuspension(t, db); row.Check != "email_mailbox_compromise" {
		t.Fatalf("row = %+v", row)
	}
}

// A login withheld by the hourly cap must not silence later sending abuse.
func TestBruteForceCrackWithheldThenSendingSuspends(t *testing.T) {
	for _, kind := range []string{signalForgedSender, signalBulkRecipients, signalReputation} {
		t.Run(kind, func(t *testing.T) {
			db, calls := evidenceCase(t)
			withCleanCapNotices(t)
			putRows(t, db, cappedRow("a@victim.example", time.Minute), cappedRow("b@victim.example", time.Minute), cappedRow("c@victim.example", time.Minute))
			cfg := eximAutoHoldConfig()
			f := stolenLogin("real@victim.example", alert.Critical)
			f.BruteForced = true
			inc := onlyIncident(t, stolenLoginResponses(cfg, []alert.Finding{f}))
			if !strings.HasPrefix(inc.Message, "Would suspend") || len(*calls) != 0 {
				t.Fatalf("login escaped cap: %+v, calls %v", inc, *calls)
			}
			// A buffered sending event can predate the incident's report time.
			s := mailboxSignal{kind: kind, key: "example.net", at: f.Timestamp, detail: "sending abuse"}
			inc = onlyIncident(t, observeMailboxSignal(cfg, f.Mailbox, s))
			if !strings.HasPrefix(inc.Message, "Suspended mailbox") || len(*calls) != 2 {
				t.Fatalf("sending was silenced: %+v, calls %v", inc, *calls)
			}
			if got := observeMailboxSignal(cfg, f.Mailbox, s); len(got) != 0 || len(*calls) != 2 {
				t.Fatalf("sending repeated response: %+v, calls %v", got, *calls)
			}
		})
	}
}

func TestBruteForceCrackReplayedFindingStaysWeak(t *testing.T) {
	db, calls := evidenceCase(t)
	f := stolenLogin("real@victim.example", alert.Critical)
	f.BruteForced = true
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var replay alert.Finding
	if err = json.Unmarshal(data, &replay); err != nil {
		t.Fatal(err)
	}
	if replay.BruteForced {
		t.Fatal("replayed finding retained process-only evidence")
	}
	if got := stolenLoginResponses(eximAutoHoldConfig(), []alert.Finding{replay}); len(got) != 0 || len(*calls) != 0 {
		t.Fatalf("replayed finding suspended alone: %+v, %v", got, *calls)
	}
	e, err := db.GetMailboxEvidence(f.Mailbox)
	if err != nil || mailboxEvidenceScore(e) != 2 {
		t.Fatalf("replayed evidence = %+v, %v", e, err)
	}
}

// A login after a few failures from an address without standing is High so
// it never blocks, yet it stays one sign for the mailbox.
func TestCrackBelowThresholdHighRecordsEvidence(t *testing.T) {
	db, calls := evidenceCase(t)
	f := stolenLogin("real@victim.example", alert.High)
	f.CompromiseSign = true
	if got := stolenLoginResponses(eximAutoHoldConfig(), []alert.Finding{f}); len(got) != 0 || len(*calls) != 0 {
		t.Fatalf("one sign acted alone: %+v, %v", got, *calls)
	}
	e, err := db.GetMailboxEvidence(f.Mailbox)
	if err != nil || len(e.Signals) != 1 || e.Signals[0].Kind != signalCrack || mailboxEvidenceScore(e) != 2 {
		t.Fatalf("evidence = %+v (err %v), want one crack sign worth 2", e, err)
	}
	inc := onlyIncident(t, observeMailboxSignal(eximAutoHoldConfig(), f.Mailbox, newCountry("RU", f.Timestamp)))
	if !strings.HasPrefix(inc.Message, "Suspended mailbox "+f.Mailbox) || len(*calls) != 2 {
		t.Fatalf("corroborated High login: incident=%+v calls=%v", inc, *calls)
	}
}

// Parking a High login drops its ledger sign. Standing is withdrawn when the
// tracker sees the login, so delayed live delivery and replay agree on it.
func TestHighMailLoginAcrossPendingReplay(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, parked := range []bool{false, true} {
		t.Run(fmt.Sprint("parked=", parked), func(t *testing.T) {
			db, calls := evidenceCase(t)
			clock := &staticClock{t: time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour)}
			tr, standing := newStandingMailTracker(t, clock)
			d := loginResponseDaemon(t, eximAutoHoldConfig(), standing)
			const mailbox = "real@victim.example"
			const login = "real+victim.example"
			standing.Note(standingIP, mailbox, clock.Now().Add(-30*time.Hour))
			standing.Note(standingIP, mailbox, clock.Now().Add(-time.Hour))
			if !standing.Has(standingIP, mailbox, clock.Now()) {
				t.Fatal("setup: no mailbox standing")
			}
			recordMail(tr, "192.0.2.1", login, login)
			f := onlyCheck(t, tr.RecordSuccess("192.0.2.1", login), "mail_account_compromised")
			if !subThresholdCrack(&f) || hasRow(standing, standingIP, mailbox) {
				t.Fatalf("login did not withdraw standing at detection: %+v", f)
			}
			f.Observation = alert.Observation{Producer: string(checkpolicy.ProducerMailJournal), Stream: "journal", Cursor: "test", ObservedAt: clock.Now()}
			clock.advance(48 * time.Hour)
			standing.Note(standingIP, mailbox, clock.Now().Add(-30*time.Hour))
			standing.Note(standingIP, mailbox, clock.Now().Add(-time.Hour))
			if parked {
				st, err := state.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				if err = st.AppendPendingFindings([]alert.Finding{f}); err != nil {
					t.Fatal(err)
				}
				out, err := st.TakePendingFindings()
				if err != nil || len(out) != 1 {
					t.Fatalf("pending findings = %+v, %v", out, err)
				}
				f.CompromiseSign = false
				if !reflect.DeepEqual(f, out[0]) {
					t.Fatalf("replayed finding = %+v, want %+v", out[0], f)
				}
				f = out[0]
			}
			batch := []alert.Finding{f}
			d.revokeLoginStanding(batch)
			d.revokeCompromisedStanding(batch)
			got := d.respondToMailEvidence(d.cfg, batch, stolenLoginResponses)
			e, err := db.GetMailboxEvidence(mailbox)
			wantScore := 2
			if parked {
				wantScore = 0
			}
			if err != nil || mailboxEvidenceScore(e) != wantScore || len(got) != 0 || len(*calls) != 0 || !hasRow(standing, standingIP, mailbox) {
				t.Fatalf("delivery changed standing or response: ledger=%+v findings=%+v calls=%v err=%v", e, got, *calls, err)
			}
		})
	}
}

func TestBruteForceCrackHighAddsNoEvidence(t *testing.T) {
	db, calls := evidenceCase(t)
	f := stolenLogin("real@victim.example", alert.High)
	f.BruteForced = true
	if got := stolenLoginResponses(eximAutoHoldConfig(), []alert.Finding{f}); len(got) != 0 || len(*calls) != 0 {
		t.Fatalf("High finding acted: %+v, %v", got, *calls)
	}
	e, err := db.GetMailboxEvidence(f.Mailbox)
	if err != nil || len(e.Signals) != 0 {
		t.Fatalf("High finding added evidence: %+v, %v", e, err)
	}
}

func TestBruteForceCrackSendingKeepsActiveIncident(t *testing.T) {
	db, calls := evidenceCase(t)
	cfg := eximAutoHoldConfig()
	f := stolenLogin("real@victim.example", alert.Critical)
	f.BruteForced = true
	onlyIncident(t, stolenLoginResponses(cfg, []alert.Finding{f}))
	row := onlySuspension(t, db)
	withLifecycleBackend(t, lifecycleBackend{
		activeFn: func([]store.MailboxSuspension) (map[string]bool, error) {
			return map[string]bool{row.ID: true}, nil
		},
		suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) {
			t.Error("active suspension repeated")
			return row, nil
		},
	})
	s := mailboxSignal{kind: signalForgedSender, at: f.Timestamp, detail: "sending abuse"}
	if got := observeMailboxSignal(cfg, f.Mailbox, s); len(got) != 0 || len(*calls) != 2 {
		t.Fatalf("active incident reported twice: %+v, calls %v", got, *calls)
	}
}
