package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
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
