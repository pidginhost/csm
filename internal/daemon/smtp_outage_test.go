package daemon

import (
	"testing"
	"time"
)

func TestSMTPRecoveryAcrossProtocols(t *testing.T) {
	for _, event := range []string{"IMAP failure", "IMAP success", "SMTP success", "SMTP failure"} {
		t.Run(event, func(t *testing.T) {
			r := newCrackRig(t)
			down := false
			probe := func() bool { return down }
			r.mail.SetBackendDownCheck(probe)
			r.smtp.SetBackendDownCheck(probe)
			crackProtos["smtp"].failN(r, crackIP, standingBox, 4)
			down = true
			const other = "192.0.2.90"
			switch event {
			case "IMAP failure":
				r.mail.Record(other, standingBox)
			case "IMAP success":
				r.mail.RecordSuccess(other, standingBox)
			case "SMTP success":
				r.smtp.RecordSuccess(other, standingBox)
			case "SMTP failure":
				r.smtp.Record(other, standingBox)
			}
			down = false
			if got := r.smtp.Record(crackIP, standingBox); len(got) != 0 {
				t.Errorf("first retry after recovery raised %+v", got)
			}
			if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
				t.Errorf("outage became a compromise after recovery: %+v", got)
			}
			crackProtos["smtp"].failN(r, other, standingBox, 2)
			onlyCheck(t, r.smtp.RecordSuccess(other, standingBox), "mail_account_compromised")
		})
	}
}

func TestSMTPFailureAtProbeRecovery(t *testing.T) {
	r := newCrackRig(t)
	r.smtp.Record(crackIP, standingBox)
	down := true
	r.smtp.SetBackendDownCheck(func() bool {
		seen := down
		down = false
		return seen
	})
	r.smtp.Record(crackIP, standingBox)
	if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatalf("a failure observed with the backend down counted: %+v", got)
	}
}

func TestSMTPRecoveryBetweenFailures(t *testing.T) {
	for _, event := range []string{"mail log", "probe"} {
		t.Run(event, func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
			tr := d.smtpAuthTracker
			for range 4 {
				tr.Record(crackIP, standingBox)
			}
			if event == "mail log" {
				d.mailAuthTracker.window = time.Minute
				for range mailBackendDegradedThreshold {
					d.mailAuthTracker.RecordBackendFailure()
				}
				clock.advance(time.Minute + time.Second)
			} else {
				fixture := newHealthFixture(t, false, 0, time.Minute, 1)
				d.authBackend = fixture.h
				tr.SetBackendDownCheck(d.authBackend.Degraded)
				for _, healthy := range []bool{false, true} {
					fixture.healthy = healthy
					if !d.emitAuthBackendFindings() {
						t.Fatal("probe reporting stopped")
					}
				}
			}
			// A second mailbox must not complete a spray across the outage.
			for retry := 1; retry <= 5; retry++ {
				got := tr.Record(crackIP, otherBox)
				if (findCheck(got, "smtp_bruteforce") != nil) != (retry == 5) {
					t.Fatalf("retry %d: %+v, want a block only at 5", retry, got)
				}
			}
		})
	}
}

// A delayed failure must not replenish either pool after the other reader
// saw an outage. The login after one fresh retry must still be clean.
func TestSMTPDelayedFailureAcrossOutage(t *testing.T) {
	r := newCrackRig(t)
	r.mail.SetBackendDownCheck(func() bool { return true })
	checked := make(chan struct{})
	reads := 0
	r.smtp.SetBackendDownCheck(func() bool {
		reads++
		if reads == 2 { // The probe under probeMu, after the early outage check.
			close(checked)
		}
		return false
	})
	r.s.mu.Lock()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		r.smtp.Record(crackIP, standingBox)
	}()
	select {
	case <-checked:
	case <-time.After(5 * time.Second):
		r.s.mu.Unlock()
		t.Fatal("SMTP never checked the shared probe")
	}
	r.mail.Record("192.0.2.90", standingBox)
	r.s.mu.Unlock()
	<-finished
	if !r.spray.FirstUntrustedFailure(crackIP).IsZero() {
		t.Fatal("the delayed failure entered spray history")
	}
	r.smtp.Record(crackIP, standingBox)
	if got := r.smtp.RecordSuccess(crackIP, standingBox); len(got) != 0 {
		t.Fatalf("first retry after recovery raised %+v", got)
	}
}

// Any local user can write the mail log file. Lines there must not pause
// SMTP detection or reset what real failures already count.
func TestFileOutageKeepsSMTPGuesses(t *testing.T) {
	built := New(sprayTestConfig("enforce"), nil, nil, "")
	if built.smtpAuthTracker.mail != built.mailAuthTracker || built.fileSMTPAuthTracker.mail != built.fileMailAuthTracker {
		t.Fatal("an SMTP tracker reads outages from lines of another trust")
	}
	d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
	for range 4 {
		d.smtpAuthTracker.RecordFailure(crackIP, standingBox, mailboxExists, trustedMailObs)
	}
	for range mailBackendDegradedThreshold {
		clock.advance(time.Second)
		d.handleMailLine("dovecot: auth: Error: sql(alice@example.net,203.0.113.161): Temporary authentication failure", fileMailObs, d.currentCfg())
	}
	if !d.fileMailAuthTracker.backendDegraded(clock.Now()) {
		t.Fatal("the file lines report no outage, so this proves nothing")
	}
	d.fileSMTPAuthTracker.RecordFailure("192.0.2.90", standingBox, mailboxExists, fileMailObs)
	if got := d.smtpAuthTracker.RecordFailure(crackIP, standingBox, mailboxExists, trustedMailObs); findCheck(got, "smtp_bruteforce") == nil {
		t.Fatalf("the fifth failure raised %+v, want a block", got)
	}
}
