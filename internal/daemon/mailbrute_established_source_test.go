package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// establishOfficeStanding gives ip established good standing on the given
// mailboxes: first success older than the failure window, latest success
// still within the good-source TTL.
func establishOfficeStanding(tr *mailAuthTracker, clock *staticClock, ip string, accounts ...string) {
	for _, a := range accounts {
		tr.RecordSuccess(ip, a)
	}
	clock.t = clock.t.Add(11 * time.Minute)
	for _, a := range accounts {
		tr.RecordSuccess(ip, a)
	}
}

// subThresholdCrack reports a login after fewer failures than the brute-force
// threshold from an address without standing: High so it never blocks the
// address, yet one sign of compromise for its mailbox.
func subThresholdCrack(f *alert.Finding) bool {
	return f != nil && f.Severity == alert.High && f.CompromiseSign && !f.BruteForced
}

func compromiseFinding(out []alert.Finding) *alert.Finding {
	for i := range out {
		if out[i].Check == "mail_account_compromised" {
			return &out[i]
		}
	}
	return nil
}

func TestMailAuthTracker_CompromiseDowngradedForEstablishedMultiMailboxSource(t *testing.T) {
	clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
	tr := newTestMailTracker(t, clock)
	ip := "203.0.113.5"
	establishOfficeStanding(tr, clock, ip, "office1@example.com", "office2@example.com")

	tr.Record(ip, "victim@example.com")
	tr.Record(ip, "victim@example.com")
	f := compromiseFinding(tr.RecordSuccess(ip, "victim@example.com"))
	if f == nil {
		t.Fatal("compromise finding must still be emitted for visibility")
	}
	if f.Severity != alert.High || f.CompromiseSign {
		t.Fatalf("finding = %+v, want High and no compromise sign for an established multi-mailbox source", f)
	}
	if !strings.Contains(f.Details, "2 other mailboxes") {
		t.Fatalf("details %q missing established-source annotation", f.Details)
	}
}

func TestMailAuthTracker_CompromiseNotSoftenedWithSingleEstablishedAccount(t *testing.T) {
	clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
	tr := newTestMailTracker(t, clock)
	ip := "203.0.113.5"
	establishOfficeStanding(tr, clock, ip, "office1@example.com")

	tr.Record(ip, "victim@example.com")
	tr.Record(ip, "victim@example.com")
	f := compromiseFinding(tr.RecordSuccess(ip, "victim@example.com"))
	if f == nil {
		t.Fatal("compromise finding missing")
	}
	if !subThresholdCrack(f) {
		t.Fatalf("finding = %+v, want a crack sign: one prior mailbox is not an office pattern", f)
	}
}

func TestMailAuthTracker_CompromiseNotSoftenedWhenOtherSuccessesAreFresh(t *testing.T) {
	clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
	tr := newTestMailTracker(t, clock)
	ip := "203.0.113.5"
	// Same-window padding successes on other mailboxes must earn nothing:
	// a stuffing run that lands two mailboxes cannot vouch for the third.
	tr.RecordSuccess(ip, "loot1@example.com")
	tr.RecordSuccess(ip, "loot2@example.com")

	tr.Record(ip, "victim@example.com")
	tr.Record(ip, "victim@example.com")
	f := compromiseFinding(tr.RecordSuccess(ip, "victim@example.com"))
	if f == nil {
		t.Fatal("compromise finding missing")
	}
	if !subThresholdCrack(f) {
		t.Fatalf("finding = %+v, want a crack sign: fresh successes are not established standing", f)
	}
}

func TestMailAuthTracker_CompromiseNotSoftenedWhenOtherStandingIsStale(t *testing.T) {
	clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
	tr := newTestMailTracker(t, clock)
	ip := "203.0.113.5"
	establishOfficeStanding(tr, clock, ip, "office1@example.com", "office2@example.com")
	clock.advance(mailGoodSourceTTL + time.Second)

	tr.Record(ip, "victim@example.com")
	tr.Record(ip, "victim@example.com")
	f := compromiseFinding(tr.RecordSuccess(ip, "victim@example.com"))
	if f == nil {
		t.Fatal("compromise finding missing")
	}
	if !subThresholdCrack(f) {
		t.Fatalf("finding = %+v, want a crack sign: stale standing must not vouch for a compromise", f)
	}
}

func TestMailAuthTracker_DowngradedCompromiseDoesNotTrainGoodSource(t *testing.T) {
	clock := &staticClock{t: time.Date(2026, 4, 14, 12, 0, 0, 0, time.UTC)}
	tr := newTestMailTracker(t, clock)
	ip := "203.0.113.5"
	establishOfficeStanding(tr, clock, ip, "office1@example.com", "office2@example.com")

	tr.Record(ip, "victim@example.com")
	tr.Record(ip, "victim@example.com")
	f := compromiseFinding(tr.RecordSuccess(ip, "victim@example.com"))
	if f == nil || f.Severity != alert.High {
		t.Fatalf("expected downgraded compromise finding, got %+v", f)
	}
	if _, ok := tr.ExportGoodSource()[ip]["victim@example.com"]; ok {
		t.Fatal("a downgraded compromise success must not establish good-source standing")
	}
}

func TestEstablishedAdvisoryCannotSilenceMailboxEvidence(t *testing.T) {
	const office, newIP, mailbox = "192.0.2.1", "192.0.2.2", "owner@example.com"
	for _, failures := range []int{2, 5} {
		clock := &staticClock{t: standingBase}
		tr := newTestMailTracker(t, clock)
		establishOfficeStanding(tr, clock, office, "one@example.com", "two@example.com")
		for _, ip := range []string{office, newIP} {
			for range failures {
				tr.Record(ip, mailbox)
			}
			f := compromiseFinding(tr.RecordSuccess(ip, mailbox))
			switch {
			case ip == office:
				if f == nil || f.Severity != alert.High || f.CompromiseSign {
					t.Fatalf("office login = %+v, want advisory", f)
				}
			case failures < tr.perIPThreshold:
				if !subThresholdCrack(f) {
					t.Errorf("login after %d failures = %+v, want a mailbox sign", failures, f)
				}
			case f == nil || f.Severity != alert.Critical || !f.BruteForced:
				t.Errorf("login after %d failures = %+v, want guessed login", failures, f)
			}
		}
	}
}

func TestMultiMailboxHistoryAcrossAddressSpellings(t *testing.T) {
	const ip, alias, mailbox = "192.0.2.1", "::ffff:192.0.2.1", "owner@example.com"
	for _, second := range []string{"one@example.com", "two@example.com"} {
		clock := &staticClock{t: standingBase}
		tr := newTestMailTracker(t, clock)
		tr.RecordSuccess(ip, "one@example.com")
		tr.RecordSuccess(alias, second)
		clock.advance(tr.window + time.Second)
		recordMail(tr, ip, mailbox, mailbox)
		f := compromiseFinding(tr.RecordSuccess(ip, mailbox))
		wantSign := second == "one@example.com"
		if f == nil || f.Severity != alert.High || f.CompromiseSign != wantSign {
			t.Errorf("history on %s and one@example.com: finding = %+v, want sign %v", second, f, wantSign)
		}
	}
}
