package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

func TestMailCrackMailboxSpellings(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	names := []string{standingBox, "box+example.com", "box%example.com"}
	for proto, p := range crackProtos {
		for i, login := range names {
			t.Run(proto+"/"+login, func(t *testing.T) {
				r := newCrackRig(t)
				earnStanding(t, r.s, standingIP, names...)
				earnStanding(t, r.s, standingIP, otherBox)
				p.fail(r, crackIP, names[(i+1)%3])
				p.fail(r, "::ffff:"+crackIP, names[(i+2)%3])
				f := onlyCheck(t, p.login(r, crackIP, login, true), "mail_account_compromised")
				if !subThresholdCrack(&f) || f.Mailbox != login {
					t.Fatalf("want one sign for the logged name %q, got %+v", login, f)
				}
				for _, name := range names {
					if hasRow(r.s, standingIP, name) {
						t.Errorf("standing on %s survived", name)
					}
					if got := p.login(r, crackIP, name, true); len(got) != 0 {
						t.Errorf("repeated login on %s alerted: %+v", name, got)
					}
				}
				if !hasRow(r.s, standingIP, otherBox) || r.s.Len() != 1 || r.spray.TrustSize() != 0 {
					t.Error("login changed unrelated standing or earned trust")
				}
			})
		}
	}
}

func TestMailCrackLiteralLoginNames(t *testing.T) {
	useHost(t, platform.PanelNone, platform.MTAPostfix)
	names := []string{standingBox, "box+example.com", "box%example.com"}
	for proto, p := range crackProtos {
		for i, login := range names {
			t.Run(proto+"/"+login, func(t *testing.T) {
				r := newCrackRig(t)
				earnStanding(t, r.s, standingIP, names...)
				p.fail(r, crackIP, names[(i+1)%3])
				p.fail(r, crackIP, names[(i+2)%3])
				if got := p.login(r, crackIP, login, true); len(got) != 0 {
					t.Fatalf("unrelated logins counted together: %+v", got)
				}
				p.failN(r, crackIP, login, 2)
				f := onlyCheck(t, p.login(r, crackIP, login, true), "mail_account_compromised")
				if !subThresholdCrack(&f) || f.Mailbox != login {
					t.Fatalf("wrong finding for %s: %+v", login, f)
				}
				for _, name := range names {
					if hasRow(r.s, standingIP, name) != (name != login) {
						t.Errorf("wrong standing for %s after login on %s", name, login)
					}
				}
			})
		}
	}
}

func TestMailCrackLiteralLoginStandingAfterDelivery(t *testing.T) {
	useHost(t, platform.PanelNone, platform.MTAPostfix)
	r := newCrackRig(t)
	withMailboxResponseStanding(t, r.s)
	earnStanding(t, r.s, standingIP, standingBox)
	const literal = "box+example.com"
	crackProtos["imap"].failN(r, crackIP, literal, r.mail.perIPThreshold)
	out := r.mail.RecordSuccess(crackIP, literal)
	f := onlyCheck(t, out, "mail_account_compromised")
	if f.Severity != alert.Critical || !f.BruteForced || f.Mailbox != literal {
		t.Fatalf("wrong literal login: %+v", f)
	}
	stolenLoginResponses(dryRunConfig(), out)
	if !hasRow(r.s, standingIP, standingBox) {
		t.Error("delivering a literal login alert withdrew another mailbox's standing")
	}
}

func TestMailCrackRevokesMailboxAliases(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	r := newCrackRig(t)
	const alias = "box%example.com"
	r.mail.RecordSuccess(crackIP, alias)
	earnStanding(t, r.s, standingIP, "box+example.com")
	recordMail(r.mail, crackIP, standingBox, standingBox)
	onlyCheck(t, crackProtos["imap"].login(r, crackIP, standingBox, false), "mail_account_compromised")
	if !hasRow(r.s, standingIP, "box+example.com") || !hasRow(r.s, crackIP, alias) ||
		len(r.mail.ExportGoodSource()[crackIP]) != 1 || r.spray.TrustSize() != 1 {
		t.Fatal("an untrusted login withdrew mailbox history")
	}
	onlyCheck(t, r.mail.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
	if r.s.Len() != 0 || len(r.mail.ExportGoodSource()) != 0 || r.spray.TrustSize() != 0 {
		t.Fatal("an alias kept standing or trust after the trusted login")
	}
}

func TestMailCrackStandingCapAcrossMailboxSpellings(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	r := newCrackRig(t)
	earnStanding(t, r.s, crackIP, standingBox)
	crackProtos["imap"].failN(r, crackIP, "box+example.com", standingFailureCap*r.mail.perIPThreshold)
	f := onlyCheck(t, r.mail.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
	if f.Severity != alert.High || !f.BruteForced || f.CompromiseSign || !hasRow(r.s, crackIP, standingBox) {
		t.Fatalf("standing lost at the limit: %+v", f)
	}
	r.mail.Record(crackIP, "box%example.com")
	f = onlyCheck(t, r.mail.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
	if f.Severity != alert.Critical || !f.BruteForced || hasRow(r.s, crackIP, standingBox) {
		t.Fatalf("standing survived above the limit: %+v", f)
	}
}

func TestMailCrackHistoryAcrossMailboxSpellings(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, history := range []string{"fresh", "restored", "other mailbox"} {
		t.Run(history, func(t *testing.T) {
			r := newCrackRig(t)
			switch history {
			case "fresh":
				r.mail.RecordSuccess(crackIP, "box+example.com")
				r.mail.RecordSuccess(crackIP, "box%example.com.")
			case "restored":
				r.mail.LoadGoodSource(goodSourceSnapshot{crackIP: {
					"box%example.com": {First: standingBase.Add(-time.Hour), Last: standingBase},
				}}, standingBase)
			case "other mailbox":
				establishOfficeStanding(r.mail, r.clock, crackIP, otherBox, "other+example.com")
			}
			recordMail(r.mail, crackIP, standingBox, standingBox)
			got := r.mail.RecordSuccess(crackIP, standingBox)
			if history == "other mailbox" {
				f := onlyCheck(t, got, "mail_account_compromised")
				if !subThresholdCrack(&f) {
					t.Fatalf("one other mailbox counted twice: %+v", f)
				}
			} else if len(got) != 0 {
				t.Fatalf("known client reported: %+v", got)
			}
		})
	}
}

func TestMailCrackKeepsFullLoginNames(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	r := newCrackRig(t)
	prefix := strings.Repeat("a", maxSprayMailboxBytes)
	box := prefix + "@example.com"
	recordMail(r.mail, crackIP, box, box)
	if got := r.mail.RecordSuccess(crackIP, prefix+"@example.net"); len(got) != 0 {
		t.Fatalf("different long names counted together: %+v", got)
	}
	f := onlyCheck(t, r.mail.RecordSuccess(crackIP, box), "mail_account_compromised")
	if !subThresholdCrack(&f) || f.Mailbox != box {
		t.Fatalf("lost the original long login: %+v", f)
	}
}

// Disabling the per-IP threshold leaves the same-mailbox login verdict on.
func TestMailCrackDisabledThresholdVerdict(t *testing.T) {
	for _, tc := range []struct {
		name                string
		failures, successes int
		report              bool
	}{
		{"single failure", 1, 0, false},
		{"repeated failures", 2, 0, true},
		{"matching successes", 2, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCrackRig(t)
			r.mail.perIPThreshold = 0
			for range tc.successes {
				r.mail.RecordSuccess(crackIP, standingBox)
			}
			crackProtos["imap"].failN(r, crackIP, standingBox, tc.failures)
			got := r.mail.RecordSuccess(crackIP, standingBox)
			if tc.report {
				onlyCheck(t, got, "mail_account_compromised")
				if len(r.mail.ExportGoodSource()) != 0 || r.spray.TrustSize() != 0 {
					t.Error("reported login earned trust")
				}
			} else if len(got) != 0 {
				t.Fatalf("unexpected report: %+v", got)
			}
		})
	}
}

func TestMailCrackThresholdWeightAndStanding(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		threshold                  int
		owner, overDaily           bool
		severity                   alert.Severity
		brute, sign, keepsStanding bool
	}{
		{"disabled", 0, false, false, alert.High, false, true, false},
		{"disabled with standing", 0, true, false, alert.High, false, false, true},
		{"daily cap still applies", 0, true, true, alert.High, false, true, false},
		{"enabled", 2, false, false, alert.Critical, true, false, false},
		{"enabled with standing", 2, true, false, alert.High, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCrackRig(t)
			r.mail.perIPThreshold = tc.threshold
			if tc.owner {
				earnStanding(t, r.s, crackIP, standingBox)
			}
			if tc.overDaily {
				for range standingDailyFailureCap {
					r.s.NoteFailure(crackIP, standingBox, standingBase)
				}
			}
			recordMail(r.mail, crackIP, standingBox, standingBox)
			f := onlyCheck(t, r.mail.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
			if f.Severity != tc.severity || f.BruteForced != tc.brute || f.CompromiseSign != tc.sign {
				t.Errorf("wrong compromise weight: %+v", f)
			}
			if got := r.s.Has(crackIP, standingBox, standingBase); got != tc.keepsStanding {
				t.Errorf("standing = %v, want %v", got, tc.keepsStanding)
			}
		})
	}
}

// A short login has no account spray entry. Only its compromise alerts
// refresh the mailbox's activity time.
func TestMailCrackQuietPeriodAfterPurge(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	const login = "postmaster"
	report := func() []alert.Finding {
		recordMail(tr, crackIP, login, login)
		return tr.RecordSuccess(crackIP, login)
	}
	onlyCheck(t, report(), "mail_account_compromised")
	clock.advance(tr.suppression)
	onlyCheck(t, report(), "mail_account_compromised")
	clock.advance(time.Minute)
	if got := tr.RecordSuccess(crackIP, login); len(got) != 0 {
		t.Fatalf("repeat alerted immediately: %+v", got)
	}
	clock.advance(tr.window)
	tr.Purge()
	if got := report(); len(got) != 0 {
		t.Fatalf("purge ended the quiet period early: %+v", got)
	}
	clock.t = standingBase.Add(2*tr.suppression - time.Second)
	if got := report(); len(got) != 0 {
		t.Fatalf("repeat alerted before expiry: %+v", got)
	}
	clock.advance(time.Second)
	onlyCheck(t, tr.RecordSuccess(crackIP, login), "mail_account_compromised")
}
