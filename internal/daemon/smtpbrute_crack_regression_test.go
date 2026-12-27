package daemon

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

func TestSMTPCrackSeparateLogins(t *testing.T) {
	useHost(t, platform.PanelNone, platform.MTAPostfix)
	prefix := strings.Repeat("a", maxSprayMailboxBytes)
	for _, pair := range [][2]string{
		{"box+example.com", standingBox},
		{"box%example.com", standingBox},
		{prefix + "@example.com", prefix + "@example.net"},
		{prefix + "suffix", prefix},
	} {
		r := newCrackRig(t)
		earnStanding(t, r.s, standingIP, pair[1])
		crackProtos["smtp"].failN(r, crackIP, pair[0], 5)
		if got := r.smtp.RecordSuccess(crackIP, pair[1]); len(got) != 0 || !hasRow(r.s, standingIP, pair[1]) {
			t.Errorf("different logins %q and %q created a crack or lost standing", pair[0], pair[1])
		}
	}
}

func TestSMTPCrackAliasQuietPeriod(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, first := range []string{"smtp", "imap"} {
		for _, alias := range []string{"box+example.com", "box%example.com.", "box@example.com."} {
			r := newCrackRig(t)
			names := map[string]string{"smtp": alias, "imap": standingBox}
			for proto, name := range names {
				crackProtos[proto].failN(r, crackIP, name, 5)
			}
			onlyCheck(t, crackProtos[first].login(r, crackIP, names[first], true), "mail_account_compromised")
			for proto, name := range names {
				if got := crackProtos[proto].login(r, crackIP, name, true); len(got) != 0 {
					t.Errorf("%s after %s repeated the crack of %s", proto, first, alias)
				}
			}
		}
	}
}

func TestSMTPCrackRevokesAliasTrust(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	r := newCrackRig(t)
	r.mail.RecordSuccess(crackIP, standingBox)
	crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
	onlyCheck(t, r.smtp.RecordSuccess(crackIP, "box+example.com"), "mail_account_compromised")
	r.clock.advance(7 * time.Hour)
	r.mail.RecordSuccess(crackIP, standingBox)
	r.smtp.RecordSuccess(crackIP, "box%example.com")
	if r.spray.TrustSize() != 0 || len(r.mail.ExportGoodSource()) != 0 || r.s.Len() != 0 {
		t.Fatal("cracked password earned trust or standing under another spelling")
	}
}

func TestSMTPCrackRequiresDistinctEstablishedMailboxes(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, proto := range crackProtos {
		r := newCrackRig(t)
		proto.login(r, crackIP, "one@example.com", true)
		proto.login(r, crackIP, "one+example.com", true)
		r.clock.advance(11 * time.Minute)
		crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
		f := onlyCheck(t, r.smtp.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
		if f.Severity != alert.Critical {
			t.Error("two spellings of one login counted as two established mailboxes")
		}
	}
}

func TestSMTPCrackEstablishedHistory(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, setup := range []string{"alias", "longer IMAP window", "restored IMAP history"} {
		t.Run(setup, func(t *testing.T) {
			r := newCrackRig(t)
			switch setup {
			case "alias":
				r.smtp.RecordSuccess(crackIP, "box+example.com")
			case "longer IMAP window":
				r.spray.cfg.TrustAge = time.Hour
				r.smtp.RecordSuccess(crackIP, standingBox)
			case "restored IMAP history":
				r.mail.LoadGoodSource(goodSourceSnapshot{crackIP: {standingBox: {First: r.clock.Now(), Last: r.clock.Now()}}}, r.clock.Now())
			}
			r.clock.advance(11 * time.Minute)
			crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
			if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
				t.Fatal("known client reported as a crack")
			}
		})
	}
}

func TestSMTPCrackStandingUsesOwnEpisode(t *testing.T) {
	r := newCrackRig(t)
	const owner, neighbor = "2001:db8::1", "2001:db8::2"
	r.clock.t = standingBase.Add(-72 * time.Hour)
	for r.clock.Now().Before(standingBase) {
		r.spray.Failure(neighbor, standingBox, mailboxExists)
		r.clock.advance(3 * time.Hour)
	}
	earnStanding(t, r.s, owner, standingBox)
	crackProtos["smtp"].failN(r, owner, standingBox, 5)
	f := onlyCheck(t, r.smtp.RecordSuccess(owner, standingBox), "mail_account_compromised")
	if f.Severity != alert.High || f.CompromiseSign || !r.s.Has(owner, standingBox, r.clock.Now()) {
		t.Fatal("a neighbor's earlier failures withdrew standing")
	}
}

func TestSMTPCrackStandingCapUsesCredentialFailures(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, over := range []bool{false, true} {
		r := newCrackRig(t)
		earnStanding(t, r.s, crackIP, standingBox)
		crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
		for range standingFailureCap * r.smtp.perIPThreshold {
			if over {
				r.smtp.Record(crackIP, "box+example.com")
			} else {
				r.smtp.RecordTemporaryFailure(crackIP, standingBox, alert.Observation{})
			}
		}
		f := onlyCheck(t, r.smtp.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
		if (f.Severity == alert.Critical) != over || hasRow(r.s, crackIP, standingBox) == over {
			t.Errorf("credential cap exceeded = %v, got %v", over, f.Severity)
		}
	}
}

func TestSMTPCrackOutageRecovery(t *testing.T) {
	for _, event := range []string{"login", "mapped address", "different address", "mail log"} {
		t.Run(event, func(t *testing.T) {
			r := newCrackRig(t)
			down := false
			r.smtp.SetBackendDownCheck(func() bool { return down })
			crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
			down = event != "mail log"
			switch event {
			case "mapped address":
				r.smtp.Record("::ffff:"+crackIP, standingBox)
			case "different address":
				r.smtp.Record("192.0.2.10", standingBox)
			case "mail log":
				for range mailBackendDegradedThreshold {
					r.mail.RecordBackendFailure()
				}
			}
			if event == "login" || event == "mail log" {
				if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
					t.Fatal("crack during outage")
				}
			}
			down = false
			if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
				t.Fatal("outage became a crack after recovery")
			}
		})
	}
}

func TestSMTPCrackDisabledMemory(t *testing.T) {
	r := newCrackRig(t)
	cfg := r.spray.cfg
	r.spray.SetConfig(sprayConfig{})
	crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
	r.smtp.RecordSuccess(crackIP, standingBox)
	r.spray.SetConfig(cfg)
	if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatal("enabled detector reported failures from when it was disabled")
	}
}

func TestSMTPCrackSprayKeepsLoginIdentity(t *testing.T) {
	r := newCrackRig(t)
	r.spray.cfg.Mode, r.spray.cfg.MissingNetworks, r.spray.cfg.BlockTTL = sprayEnforce, 2, time.Hour
	for _, ip := range []string{"198.51.100.3", crackIP} {
		r.spray.Failure(ip, "missing@example.com", mailboxMissing)
	}
	crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
	f := onlyCheck(t, r.smtp.RecordSuccess(crackIP, "Box@EXAMPLE.COM"), "mail_account_compromised")
	if f.Mailbox != "Box@example.com" || !f.BruteForced || f.BlockTTL != time.Hour {
		t.Fatalf("spray verdict changed authenticated login to %q or lost evidence", f.Mailbox)
	}
}

func TestSMTPCrackStateLimits(t *testing.T) {
	r := newCrackRig(t)
	for i := range slowBruteMaxAccountsPerIP + 10 {
		r.smtp.RecordSuccess(crackIP, walkedMailbox(i))
		r.smtp.Record(standingIP, walkedMailbox(i))
	}
	if len(r.smtp.ips[crackIP].successAccounts) != slowBruteMaxAccountsPerIP ||
		len(r.smtp.ips[standingIP].failedAccounts) != slowBruteMaxAccountsPerIP {
		t.Fatal("unexpected per-IP account limit")
	}
	r.smtp.maxTracked = 20
	for i := range 100 {
		r.smtp.RecordSuccess(fmt.Sprintf("198.51.100.%d", i+1), standingBox)
		if r.smtp.Size() > r.smtp.maxTracked {
			t.Fatal("new login exceeded tracker capacity")
		}
	}
	r.clock.advance(7 * time.Hour)
	r.smtp.Purge()
	if r.smtp.Size() != 0 {
		t.Fatal("inactive entries survived purge")
	}
}

func TestSMTPCrackRestoredSprayIsNotFastEvidence(t *testing.T) {
	r := newCrackRig(t)
	crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
	saved := r.spray.Export()
	restarted := newCrackRig(t)
	if err := restarted.spray.Load(func(visit func(store.MailSprayState)) error {
		visit(saved)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	restarted.smtp.Record(crackIP, standingBox)
	if got := restarted.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatal("restored failures created a crack")
	}
}

func TestSMTPCrackProbeBetweenLogLines(t *testing.T) {
	d, clock := newPairingDaemon(t, sprayTestConfig("off"))
	fixture := newHealthFixture(t, false, 0, time.Minute, 1)
	d.authBackend = fixture.h
	d.smtpAuthTracker.SetBackendDownCheck(d.authBackend.Degraded)
	for range 5 {
		d.smtpAuthTracker.Record(crackIP, standingBox)
	}
	for _, healthy := range []bool{false, true} {
		fixture.healthy = healthy
		if !d.emitAuthBackendFindings() {
			t.Fatal("probe reporting stopped")
		}
		clock.advance(time.Second)
	}
	if got := d.smtpAuthTracker.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatal("probe outage with no intervening login became a crack")
	}
}

func TestSMTPCrackReplayKeepsHistorySeparate(t *testing.T) {
	cfg := sprayTestConfig("off")
	cfg.Thresholds.SMTPBruteForceMaxTracked = 1000
	d := New(cfg, nil, nil, "")
	d.logReplay = newLogReplay()
	old := time.Now().Add(-24 * time.Hour)
	replayClock.Store(&old)
	defer replayClock.Store(nil)
	for range 5 {
		d.handleEximLine(makeEximDovecotFailLine(crackIP, standingBox), alert.Observation{ObservedAt: old}, cfg)
	}
	if d.logReplay.history == nil || d.logReplay.history.smtpAuthTracker.Size() == 0 {
		t.Fatal("historical failures were not replayed")
	}
	replayClock.Store(nil)
	if got := d.smtpAuthTracker.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatal("historical failures created a live crack")
	}
}

func TestSMTPCrackStaleTrustStartsOver(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint(restart), func(t *testing.T) {
			r := newCrackRig(t)
			r.smtp.RecordSuccess(crackIP, standingBox)
			r.clock.advance(48 * time.Hour)
			r.smtp.RecordSuccess(crackIP, standingBox)
			if restart {
				r.spray = restartSpray(t, r.spray, r.clock)
				r.smtp.SetSpray(r.spray)
				r.mail.SetSpray(r.spray)
			}
			if !r.spray.TrustedAll(crackIP, []string{standingBox}) {
				t.Fatal("the longer spray relationship should still be active")
			}
			crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
			f := onlyCheck(t, r.smtp.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
			if f.Severity != alert.Critical {
				t.Fatal("fresh login revived expired good source history")
			}
		})
	}
}

func TestSMTPCrackIMAPAliasQuietPeriod(t *testing.T) {
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, order := range [][2]string{{"smtp", "imap"}, {"imap", "smtp"}} {
		r := newCrackRig(t)
		names := map[string]string{"smtp": standingBox, "imap": "box+example.com"}
		for proto, name := range names {
			crackProtos[proto].failN(r, crackIP, name, 5)
		}
		onlyCheck(t, crackProtos[order[0]].login(r, crackIP, names[order[0]], true), "mail_account_compromised")
		if got := crackProtos[order[1]].login(r, crackIP, names[order[1]], true); len(got) != 0 {
			t.Errorf("%s after %s repeated the same crack", order[1], order[0])
		}
	}
}

func TestSMTPCrackReleaseClearsFileEvidence(t *testing.T) {
	d, clock := newPairingDaemon(t, sprayTestConfig("off"))
	for range 5 {
		d.fileSMTPAuthTracker.RecordFailure(crackIP, standingBox, mailboxExists, fileMailObs)
	}
	d.operatorReleased(crackIP)
	if got := d.fileSMTPAuthTracker.recordSuccessAt(crackIP, standingBox, clock.Now(), syslogFed, false); len(got) != 0 {
		t.Fatal("released file failures created a crack")
	}
}

func TestSMTPCrackReleasePreservesFreshLogins(t *testing.T) {
	r := newCrackRig(t)
	for range 2 {
		r.smtp.RecordSuccess(crackIP, standingBox)
	}
	r.smtp.Record(crackIP, standingBox)
	r.smtp.Forget(crackIP)
	r.spray.Forget(crackIP)
	crackProtos["smtp"].failN(r, crackIP, standingBox, 2)
	if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatal("release lost the two successes that balance the new failures")
	}
}

func TestSMTPCrackDoesNotDisplaceCleanTrust(t *testing.T) {
	r := newCrackRig(t)
	r.spray.cfg.MaxIPs = 1
	r.smtp.RecordSuccess(standingIP, otherBox)
	r.clock.advance(11 * time.Minute)
	crackProtos["smtp"].failN(r, crackIP, standingBox, 5)
	onlyCheck(t, r.smtp.RecordSuccess(crackIP, standingBox), "mail_account_compromised")
	if !r.spray.TrustedAll(standingIP, []string{otherBox}) {
		t.Fatal("a crack displaced an unrelated clean login from the trust pool")
	}
}

func TestSMTPCrackKeepsOtherAddressSprayAdvisory(t *testing.T) {
	r := newCrackRig(t)
	r.spray.cfg.Mode = sprayObserve
	r.smtp.Record(standingIP, standingBox)
	r.clock.advance(61 * time.Minute)
	for _, ip := range []string{crackIP, standingIP} {
		crackProtos["smtp"].failN(r, ip, standingBox, 2)
		f := onlyCheck(t, r.smtp.RecordSuccess(ip, standingBox), "mail_account_compromised")
		if f.SourceIP != ip || f.CompromiseSign != (ip == crackIP) {
			t.Fatal("lost the independent spray advisory or repeated a crack sign")
		}
	}
}

func TestSMTPCrackTruncatedLoginCannotEstablishSource(t *testing.T) {
	r := newCrackRig(t)
	target := strings.Repeat("x", maxSprayMailboxBytes)
	r.smtp.RecordSuccess(crackIP, target+"suffix")
	if r.s.Len() != 0 || r.spray.TrustSize() != 0 {
		t.Error("overlong login trained the shorter name")
	}
	r.clock.advance(11 * time.Minute)
	crackProtos["smtp"].failN(r, crackIP, target, 5)
	f := onlyCheck(t, r.smtp.RecordSuccess(crackIP, target), "mail_account_compromised")
	if f.Severity != alert.Critical {
		t.Fatal("overlong login protected a different account")
	}
}

// Known use of a mailbox excuses mistyped passwords, not a guessing run that
// login standing would not excuse either.
func TestSMTPCrackHistoryExcusesLimitedFailures(t *testing.T) {
	const second, third = "two@example.com", "three@example.com"
	for _, tc := range []struct {
		name    string
		known   []string // mailboxes the address already uses
		guessed string   // mailbox that takes the failures up to the limit
	}{
		{"own mailbox", []string{standingBox}, standingBox},
		{"other mailboxes", []string{second, third}, standingBox},
		{"guesses on another mailbox", []string{standingBox}, second},
	} {
		for _, over := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/over=%v", tc.name, over), func(t *testing.T) {
				r := newCrackRig(t)
				for _, mailbox := range tc.known {
					r.smtp.RecordSuccess(crackIP, mailbox)
				}
				r.clock.advance(11 * time.Minute)
				smtp := crackProtos["smtp"]
				guesses := standingFailureCap * r.smtp.perIPThreshold
				if over {
					guesses++
				}
				smtp.failN(r, crackIP, tc.guessed, guesses)
				if tc.guessed != standingBox {
					smtp.failN(r, crackIP, standingBox, 5)
				}
				critical := false
				for _, f := range r.smtp.RecordSuccess(crackIP, standingBox) {
					critical = critical || f.Check == "mail_account_compromised" && f.Severity == alert.Critical
				}
				if critical != over {
					t.Errorf("Critical compromise = %v, want %v", critical, over)
				}
			})
		}
	}
}
