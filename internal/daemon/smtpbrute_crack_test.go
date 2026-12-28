package daemon

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

const crackIP = "192.0.2.9"

// crackRig is the SMTP and IMAP trackers wired as at startup, sharing one
// spray memory and one login standing index.
type crackRig struct {
	clock *staticClock
	smtp  *smtpAuthTracker
	mail  *mailAuthTracker
	spray *mailSpray
	s     *loginStanding
}

func newCrackRig(t *testing.T) *crackRig {
	t.Helper()
	clock := &staticClock{t: standingBase}
	r := &crackRig{clock: clock, smtp: newTestTracker(t, clock), mail: newTestMailTracker(t, clock), spray: standingSpray(clock), s: newLoginStanding(clock.Now)}
	r.smtp.SetSpray(r.spray)
	r.mail.SetSpray(r.spray)
	r.smtp.SetLoginStanding(r.s)
	r.mail.SetLoginStanding(r.s)
	r.smtp.SetMailTracker(r.mail)
	return r
}

// crackProto drives one protocol of a rig.
type crackProto struct {
	fail  func(r *crackRig, ip, account string)
	login func(r *crackRig, ip, account string, trusted bool) []alert.Finding
}

var crackProtos = map[string]crackProto{
	"smtp": {
		fail: func(r *crackRig, ip, account string) { r.smtp.Record(ip, account) },
		login: func(r *crackRig, ip, account string, trusted bool) []alert.Finding {
			return r.smtp.recordSuccessAt(ip, account, r.clock.Now(), serviceLog, trusted)
		},
	},
	"imap": {
		fail: func(r *crackRig, ip, account string) { r.mail.Record(ip, account) },
		login: func(r *crackRig, ip, account string, trusted bool) []alert.Finding {
			return r.mail.recordSuccessAt(ip, account, r.clock.Now(), knownCustomerIMAP, trusted)
		},
	},
}

func (p crackProto) failN(r *crackRig, ip, account string, n int) {
	for range n {
		p.fail(r, ip, account)
	}
}

// Every case runs over both protocols and must end the same way: the same
// finding, the same standing and the same login trust.
func TestSMTPCrackMatchesIMAP(t *testing.T) {
	const owner = "198.51.100.1"
	for _, tc := range []struct {
		name     string
		run      func(r *crackRig, p crackProto) []alert.Finding
		severity alert.Severity // 0 is no finding
		sign     bool
		brute    bool
		revoked  bool // the owner's standing on the mailbox is gone
	}{
		{name: "one failure", run: func(r *crackRig, p crackProto) []alert.Finding {
			p.fail(r, crackIP, standingBox)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "two failures", severity: alert.High, sign: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, crackIP, standingBox, 2)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "brute force", severity: alert.Critical, brute: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, crackIP, standingBox, 5)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "address spellings", severity: alert.Critical, brute: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, "::ffff:"+crackIP, standingBox, 4)
			p.fail(r, crackIP, standingBox)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "mailbox case", severity: alert.High, sign: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, crackIP, "BOX@Example.COM", 2)
			return p.login(r, crackIP, "Box@EXAMPLE.com", true)
		}},
		{name: "failures left the window", run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, crackIP, standingBox, 5)
			r.clock.advance(11 * time.Minute)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "failures on another mailbox", run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, crackIP, otherBox, 2)
			return p.login(r, crackIP, standingBox, true)
		}},
		// A device that already logs in from this address holds the password.
		{name: "clean login earlier today", run: func(r *crackRig, p crackProto) []alert.Finding {
			p.login(r, crackIP, standingBox, true)
			r.clock.advance(20 * time.Minute)
			p.failN(r, crackIP, standingBox, 4)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "clean login two days ago", severity: alert.High, sign: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.login(r, crackIP, standingBox, true)
			r.clock.advance(48 * time.Hour)
			p.failN(r, crackIP, standingBox, 4)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "as many fresh logins as failures", run: func(r *crackRig, p crackProto) []alert.Finding {
			p.login(r, crackIP, standingBox, true)
			p.login(r, "::ffff:"+crackIP, standingBox, true)
			p.failN(r, crackIP, standingBox, 2)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "fewer fresh logins than failures", severity: alert.High, sign: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.login(r, crackIP, standingBox, true)
			p.failN(r, crackIP, standingBox, 2)
			return p.login(r, crackIP, standingBox, true)
		}},
		// The owner's device tried the old password first.
		{name: "standing before the failures", severity: alert.High, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, owner, standingBox, 4)
			return p.login(r, owner, standingBox, true)
		}},
		{name: "standing past the failure cap", severity: alert.Critical, brute: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.failN(r, owner, standingBox, standingFailureCap*5+1)
			return p.login(r, owner, standingBox, true)
		}},
		{name: "office with two other mailboxes", severity: alert.High, brute: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.login(r, crackIP, "a@example.com", true)
			p.login(r, crackIP, "b@example.com", true)
			r.clock.advance(20 * time.Minute)
			p.failN(r, crackIP, standingBox, 5)
			return p.login(r, crackIP, standingBox, true)
		}},
		{name: "other mailboxes joined during the attack", severity: alert.Critical, brute: true, revoked: true, run: func(r *crackRig, p crackProto) []alert.Finding {
			p.fail(r, crackIP, standingBox)
			p.login(r, crackIP, "a@example.com", true)
			p.login(r, crackIP, "b@example.com", true)
			r.clock.advance(20 * time.Minute)
			p.failN(r, crackIP, standingBox, 5)
			return p.login(r, crackIP, standingBox, true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type result struct {
				findings []alert.Finding
				trust    map[sprayTrustKey]sprayTrust
				rows     map[string]store.LoginStanding
			}
			got := map[string]result{}
			for name, p := range crackProtos {
				r := newCrackRig(t)
				earnStanding(t, r.s, owner, standingBox)
				findings := tc.run(r, p)
				res := result{findings: findings, trust: r.spray.trust, rows: map[string]store.LoginStanding{}}
				for k, row := range r.s.rows {
					res.rows[k.String()] = row.export()
				}
				got[name] = res
				if tc.severity == 0 {
					if len(findings) != 0 {
						t.Errorf("%s: findings = %+v, want none", name, findings)
					}
				} else {
					f := onlyCheck(t, findings, "mail_account_compromised")
					if f.Severity != tc.severity || f.CompromiseSign != tc.sign || f.BruteForced != tc.brute {
						t.Errorf("%s: finding = %+v, want severity %v, sign %v, brute %v", name, f, tc.severity, tc.sign, tc.brute)
					}
				}
				if hasRow(r.s, owner, standingBox) == tc.revoked {
					t.Errorf("%s: owner's standing revoked = %v, want %v", name, !tc.revoked, tc.revoked)
				}
			}
			if !reflect.DeepEqual(got["smtp"], got["imap"]) {
				t.Errorf("protocols differ:\nsmtp %+v\nimap %+v", got["smtp"], got["imap"])
			}
		})
	}
}

// The three cPanel spellings name one mailbox. Guesses may mix them, and a
// crack of one withdraws the standing earned under any of them.
func TestSMTPCrackCoversMailboxSpellings(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	names := []string{"box@example.com", "box+example.com", "box%example.com"}
	for _, guessed := range names {
		t.Run(guessed, func(t *testing.T) {
			r := newCrackRig(t)
			for _, name := range names {
				earnStanding(t, r.s, standingIP, name)
			}
			earnStanding(t, r.s, standingIP, otherBox)
			r.smtp.Record(crackIP, names[0])
			r.smtp.Record(crackIP, names[1])
			f := findCheck(r.smtp.RecordSuccess(crackIP, guessed), "mail_account_compromised")
			if !subThresholdCrack(f) {
				t.Fatalf("crack = %+v, want a crack sign", f)
			}
			for _, name := range names {
				if hasRow(r.s, standingIP, name) {
					t.Errorf("standing on %s survived the crack", name)
				}
			}
			if !hasRow(r.s, standingIP, otherBox) {
				t.Error("the crack withdrew another mailbox's standing")
			}
		})
	}
}

// One stolen password used over both protocols alerts once per class, in
// either order, and the quiet period outlives the trackers' purge.
func TestCrackOverBothProtocolsAlertsOnce(t *testing.T) {
	for _, order := range [][2]string{{"smtp", "imap"}, {"imap", "smtp"}} {
		for _, failures := range []int{2, 5} {
			for _, owner := range []bool{false, true} {
				t.Run(fmt.Sprint(order, "/failures=", failures, "/owner=", owner), func(t *testing.T) {
					r := newCrackRig(t)
					if owner {
						earnStanding(t, r.s, crackIP, standingBox)
					}
					for _, name := range order {
						crackProtos[name].failN(r, crackIP, standingBox, failures)
					}
					onlyCheck(t, crackProtos[order[0]].login(r, crackIP, standingBox, true), "mail_account_compromised")
					if got := crackProtos[order[1]].login(r, crackIP, standingBox, true); len(got) != 0 {
						t.Fatalf("the same crack alerted again: %+v", got)
					}
					if owner != hasRow(r.s, crackIP, standingBox) {
						t.Fatalf("owner's standing kept = %v, want %v", !owner, owner)
					}
				})
			}
		}
	}
}

func TestSMTPCrackQuietPeriodSurvivesPurge(t *testing.T) {
	r := newCrackRig(t)
	r.mail.Record("198.51.100.77", standingBox)
	r.clock.advance(50 * time.Minute)
	recordSMTP(r.smtp, crackIP, standingBox, standingBox)
	onlyCheck(t, r.smtp.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
	r.clock.advance(45 * time.Minute)
	r.mail.Purge()
	recordSMTP(r.smtp, crackIP, standingBox, standingBox)
	if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatalf("alert repeated inside its quiet period: %+v", got)
	}
}

// A line any local user can write alerts but withdraws nothing, and does
// not quiet the real login that follows.
func TestSMTPUntrustedCrackRevokesNothing(t *testing.T) {
	r := newCrackRig(t)
	r.smtp.SetFileLines()
	r.mail.SetFileLines()
	earnStanding(t, r.s, standingIP, standingBox)
	for _, n := range []int{2, 5} {
		recordSMTP(r.smtp, crackIP, slices.Repeat([]string{standingBox}, n)...)
		onlyCheck(t, crackProtos["smtp"].login(r, crackIP, standingBox, false), "mail_account_compromised")
	}
	if !hasRow(r.s, standingIP, standingBox) {
		t.Fatal("an untrusted login withdrew standing")
	}
	onlyCheck(t, crackProtos["smtp"].login(r, crackIP, standingBox, true), "mail_account_compromised")
}

// Local users can write login lines for an address. Those must not make a
// crack from it look like a known client.
func TestSMTPUntrustedLoginsDoNotExcuseCrack(t *testing.T) {
	r := newCrackRig(t)
	r.smtp.SetFileLines()
	r.mail.SetFileLines()
	for range 3 {
		crackProtos["smtp"].login(r, crackIP, standingBox, false)
	}
	r.clock.advance(11 * time.Minute)
	recordSMTP(r.smtp, crackIP, standingBox, standingBox)
	onlyCheck(t, crackProtos["smtp"].login(r, crackIP, standingBox, false), "mail_account_compromised")
}

// Failures the auth backend caused say nothing about a password: neither
// ones Exim answered with a temporary code nor ones during an outage, which
// starts before it is detected.
func TestSMTPCrackIgnoresOutageFailures(t *testing.T) {
	for _, name := range []string{"temporary reply", "outage", "outage found late"} {
		t.Run(name, func(t *testing.T) {
			r := newCrackRig(t)
			earnStanding(t, r.s, standingIP, standingBox)
			down := name == "outage"
			r.smtp.SetBackendDownCheck(func() bool { return down })
			for range 6 {
				if name == "temporary reply" {
					r.smtp.RecordTemporaryFailure(crackIP, standingBox, alert.Observation{})
				} else {
					r.smtp.Record(crackIP, standingBox)
				}
			}
			if name == "outage found late" {
				down = true
				r.smtp.Record(crackIP, standingBox)
			}
			if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
				t.Fatalf("a login during the outage raised %+v", got)
			}
			down = false
			if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
				t.Fatalf("outage failures made a crack: %+v", got)
			}
			if !hasRow(r.s, standingIP, standingBox) {
				t.Fatal("outage failures withdrew standing")
			}
		})
	}
}

// Every accepted message is a login. A known client leaves no state in the
// tracker, and a new one's is bounded and purged.
func TestSMTPCrackLoginStateBounded(t *testing.T) {
	r := newCrackRig(t)
	for range 2 * slowBruteMaxTimesPerIP {
		r.smtp.RecordSuccess(crackIP, standingBox)
	}
	if n := len(r.smtp.ips[crackIP].successAccounts[standingBox]); n != slowBruteMaxTimesPerIP {
		t.Fatalf("kept %d login times, want the cap %d", n, slowBruteMaxTimesPerIP)
	}
	r.clock.advance(71 * time.Minute)
	r.smtp.Purge()
	r.smtp.RecordSuccess(crackIP, standingBox)
	if n := r.smtp.Size(); n != 0 {
		t.Fatalf("a known client's login left %d entries", n)
	}
	recordSMTP(r.smtp, "198.51.100.8", slices.Repeat([]string{otherBox}, 3)...)
	r.clock.advance(11 * time.Minute)
	r.smtp.Purge()
	if n := len(r.smtp.ips["198.51.100.8"].failedAccounts); n != 0 {
		t.Fatalf("purge kept %d expired failure counts", n)
	}
}

// An operator release forgets the failures behind a crack.
func TestSMTPCrackForgetsReleasedFailures(t *testing.T) {
	r := newCrackRig(t)
	recordSMTP(r.smtp, crackIP, slices.Repeat([]string{standingBox}, 5)...)
	r.smtp.Forget(crackIP)
	r.spray.Forget(crackIP)
	if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatalf("released failures made a crack: %+v", got)
	}
}

// A guessed login found by both detectors is one finding that keeps the
// spray block's length and the mailbox evidence.
func TestSMTPCrackAndSprayVerdictMerge(t *testing.T) {
	r := newCrackRig(t)
	spray := newMailSpray(sprayConfig{
		Mode: sprayEnforce, Window: 7 * 24 * time.Hour, TrustAge: 10 * time.Minute,
		Suppression: time.Hour, MaxIPs: 20000, MissingNetworks: 2, BlockTTL: time.Hour,
	}, r.clock.Now)
	r.smtp.SetSpray(spray)
	r.mail.SetSpray(spray)
	spray.Failure("198.51.100.3", "missing@example.com", mailboxMissing)
	spray.Failure(crackIP, "missing@example.com", mailboxMissing)
	recordSMTP(r.smtp, crackIP, slices.Repeat([]string{standingBox}, 5)...)
	f := onlyCheck(t, r.smtp.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
	if f.Severity != alert.Critical || f.BlockTTL != time.Hour || !f.BruteForced {
		t.Fatalf("finding = %+v, want the spray block with crack evidence", f)
	}
	if _, emits := r.smtp.Stats(); emits != 2 { // the brute force and the login
		t.Fatalf("emitted = %d, want 2", emits)
	}
}

// Exim, Postfix and Stalwart SMTP logins all reach the detector through the
// daemon's own wiring.
func TestSMTPCrackFromEveryLog(t *testing.T) {
	run := map[string]func(t *testing.T) []alert.Finding{}
	for name, src := range smtpLoginSources {
		run[name] = func(t *testing.T) []alert.Finding {
			d, clock := newPairingDaemon(t, sprayTestConfig("off"))
			for range 5 {
				src.feed(d, clock, src.failure(crackIP, standingBox)...)
			}
			return src.feed(d, clock, src.login(crackIP, standingBox)...)
		}
	}
	run["stalwart"] = func(t *testing.T) []alert.Finding {
		cfg := sprayTestConfig("off")
		d, clock := newStalwartAuthDaemon(t, cfg)
		d.mailSpray = newMailSpray(sprayConfigFromThresholds(cfg), clock.Now)
		d.smtpAuthTracker.SetSpray(d.mailSpray)
		d.mailAuthTracker.SetSpray(d.mailSpray)
		d.smtpAuthTracker.SetMailTracker(d.mailAuthTracker)
		account := fmt.Sprintf(", accountName = %q", standingBox)
		feedStalwart(d, repeatLine(stalwartLine(clock.Now(), "auth.failed", 587, crackIP, account), 5)...)
		return feedStalwart(d, stalwartLine(clock.Now(), "auth.success", 587, crackIP, account))
	}
	for name, crack := range run {
		t.Run(name, func(t *testing.T) {
			f := onlyCheck(t, crack(t), "mail_account_compromised")
			if f.Severity != alert.Critical || !f.BruteForced || f.SourceIP != crackIP || f.Mailbox != standingBox {
				t.Fatalf("finding = %+v", f)
			}
			if !strings.HasPrefix(f.Message, "Mail account compromise: successful login for ") {
				t.Fatalf("message = %q", f.Message)
			}
		})
	}
}

// The two trackers run on different log readers and share one response.
func TestSMTPCrackConcurrentWithIMAP(t *testing.T) {
	r := newCrackRig(t)
	var wg sync.WaitGroup
	for _, p := range crackProtos {
		for i := range 4 {
			wg.Go(func() {
				ip := fmt.Sprintf("192.0.2.%d", 20+i)
				for range 50 {
					p.failN(r, ip, standingBox, 2)
					p.login(r, ip, standingBox, true)
				}
				r.smtp.Purge()
				r.mail.Purge()
			})
		}
	}
	wg.Wait()
	if r.spray.TrustSize() != 0 {
		t.Fatal("a crack earned login trust")
	}
}

func TestNewWiresSMTPCrackDetector(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	if d.smtpAuthTracker.mail != d.mailAuthTracker || d.fileSMTPAuthTracker.mail != d.fileMailAuthTracker {
		t.Fatal("an SMTP tracker does not report cracks to the mail tracker of the same log")
	}
}

// A guessed SMTP login suspends the mailbox like an IMAP one, and the same
// password seen over IMAP adds no second response.
func TestSMTPCrackSuspendsMailboxOnce(t *testing.T) {
	_, calls := evidenceCase(t)
	r := newCrackRig(t)
	r.clock.t = time.Now().UTC().Truncate(time.Second)
	const box = "real@victim.example"
	var incidents []alert.Finding
	for _, name := range []string{"smtp", "imap"} {
		crackProtos[name].failN(r, crackIP, box, 5)
	}
	for _, name := range []string{"smtp", "imap"} {
		incidents = append(incidents, stolenLoginResponses(eximAutoHoldConfig(), crackProtos[name].login(r, crackIP, box, true))...)
	}
	onlyIncident(t, incidents)
	if !reflect.DeepEqual(*calls, [][]string{uapiArgs("suspend_login"), uapiArgs("suspend_outgoing")}) {
		t.Fatalf("uapi calls = %v, want one suspension", *calls)
	}
}
