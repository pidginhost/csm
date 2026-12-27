package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

type recoveryTracker interface {
	Record(string, string) []alert.Finding
	SetBackendDownCheck(func() bool)
}

func recoveryTrackers(t *testing.T, clock *staticClock) map[string]recoveryTracker {
	t.Helper()
	return map[string]recoveryTracker{"mail": newTestMailTracker(t, clock), "smtp": newTestTracker(t, clock)}
}

func TestOutageOtherClientSlowWindow(t *testing.T) {
	clock := &staticClock{t: standingBase}
	for proto, tr := range recoveryTrackers(t, clock) {
		t.Run(proto, func(t *testing.T) {
			down := false
			tr.SetBackendDownCheck(func() bool { return down })
			for i := range 9 {
				tr.Record(capIP, fmt.Sprintf("box%d@example.com", i))
				clock.advance(3 * time.Minute)
			}
			down = true
			tr.Record("192.0.2.90", capOwn)
			down = false
			clock.advance(time.Second)
			for i := range 10 {
				got := tr.Record(capIP, fmt.Sprintf("next%d@example.com", i))
				if (findCheck(got, proto+"_bruteforce") != nil) != (i == 9) {
					t.Fatalf("post-recovery failure %d: %+v, want a block only at 10", i+1, got)
				}
				clock.advance(3 * time.Minute)
			}
		})
	}
}

func TestAuthOutageRecoverySameTimestamp(t *testing.T) {
	clock := &staticClock{t: standingBase}
	for proto, tr := range recoveryTrackers(t, clock) {
		down := true
		tr.SetBackendDownCheck(func() bool { return down })
		tr.Record(capIP, capOwn)
		down = false
		for i := range 5 {
			got := tr.Record(capIP, capOwn)
			if (findCheck(got, proto+"_bruteforce") != nil) != (i == 4) {
				t.Errorf("%s recovery failure %d: %+v, want block only at 5", proto, i+1, got)
			}
		}
	}
}

func TestMailOutageRetryKeepsCompromiseEvidence(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	down := true
	tr.SetBackendDownCheck(func() bool { return down })
	for range 4 {
		tr.Record(capIP, capOwn)
	}
	down = false
	clock.advance(time.Second)
	if got := tr.Record(capIP, capOwn); len(got) != 0 {
		t.Fatalf("retry blocked: %+v", got)
	}
	if f := compromiseFinding(tr.RecordSuccess(capIP, capOwn)); f == nil || !f.BruteForced || f.Severity != alert.Critical {
		t.Fatalf("login after five failures: %+v, want a compromise", f)
	}
}

func TestMailOutageOnlyServerDiagnosticCounts(t *testing.T) {
	for _, line := range []string{
		"dovecot: auth: Error: sql(Temporary authentication failure,203.0.113.9): invalid username",
		"dovecot: auth-worker(12): Warning: pam(internal error,203.0.113.9): invalid username",
		"dovecot: auth: Error: sql(a,203.0.113.9): invalid username: Temporary authentication failure",
		"dovecot: auth-worker(12): Error: pam(a,203.0.113.9): invalid username: internal error",
		"dovecot: auth: Error: sql(a,203.0.113.9): invalid username: Failed to connect to cpdoveauthd.sock",
		"dovecot: auth: Error: login(?): invalid username: x,192.0.2.7): Temporary authentication failure",
		"dovecot: auth-worker(12): Error: pam(?,master,<abc>): rejected login x,2001:db8::5): Internal error",
		"dovecot: imap(user): Error: Failed to connect to cpdoveauthd.sock",
	} {
		d, clock := newPairingDaemon(t, sprayTestConfig("off"))
		for range mailBackendDegradedThreshold {
			feed(d, clock, line)
		}
		if len(d.mailAuthTracker.backendErr) != 0 {
			t.Errorf("counted client text as an outage: %q", line)
		}
	}
}

func TestOutageOtherClientSprayWindow(t *testing.T) {
	for _, proto := range []string{"mail", "smtp"} {
		d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
		var tr recoveryTracker = d.mailAuthTracker
		if proto == "smtp" {
			tr = d.smtpAuthTracker
		}
		down := false
		tr.SetBackendDownCheck(func() bool { return down })
		record := func(ip, box string) []alert.Finding {
			clock.advance(time.Second)
			if proto == "smtp" {
				return d.smtpAuthTracker.RecordObserved(ip, box, trustedMailObs)
			}
			return d.mailAuthTracker.RecordObserved(ip, box, trustedMailObs)
		}
		record(capIP, capOwn)
		down = true
		record("192.0.2.90", capOwn)
		down = false
		if got := record(capIP, "second@example.com"); len(got) != 0 {
			t.Errorf("%s first retry: %+v", proto, got)
		}
		if got := record(capIP, "third@example.com"); findCheck(got, proto+"_bruteforce") == nil {
			t.Errorf("%s fresh spray missed: %+v", proto, got)
		}
	}
}

func TestGoodSourceCapReachedByFirstFailureOnAlias(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	establishOfficeStanding(tr, clock, capIP, capOwn, "second@example.com")
	for range 25 {
		if got := recordMail(tr, capIP, capOwn, "second@example.com"); findCheck(got, "mail_bruteforce") != nil {
			t.Fatalf("combined counts blocked: %+v", got)
		}
	}
	for range 25 {
		if got := tr.Record(capIP, capOwn); findCheck(got, "mail_bruteforce") != nil {
			t.Fatalf("blocked within the cap: %+v", got)
		}
	}
	if got := tr.Record("::ffff:"+capIP, capOwn); findCheck(got, "mail_bruteforce") == nil {
		t.Fatalf("51st failure on one mailbox: %+v, want block", got)
	}
}

func TestAuthOutageSharedProbeResetsBothProtocols(t *testing.T) {
	for _, smtpDown := range []bool{false, true} {
		d, clock := newPairingDaemon(t, sprayTestConfig("off"))
		var before, during recoveryTracker = d.mailAuthTracker, d.smtpAuthTracker
		if !smtpDown {
			before, during = during, before
		}
		down := false
		for _, tr := range []recoveryTracker{before, during} {
			tr.SetBackendDownCheck(func() bool { return down })
		}
		for range 4 {
			before.Record(capIP, capOwn)
		}
		down = true
		during.Record("192.0.2.90", capOwn)
		down = false
		clock.advance(time.Second)
		if got := before.Record(capIP, capOwn); len(got) != 0 {
			t.Errorf("SMTP during outage %v, first retry: %+v", smtpDown, got)
		}
	}
}

func TestSMTPHiddenOutageRecovery(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestTracker(t, clock)
	down := true
	tr.SetBackendDownCheck(func() bool { return down })
	for range 5 {
		tr.RecordHiddenFailure("192.0.2.1, 192.0.2.2")
	}
	down = false
	for i := range 5 {
		got := tr.RecordHiddenFailure("192.0.2.1, 192.0.2.2")
		if (findCheck(got, "smtp_bruteforce") != nil) != (i == 4) {
			t.Fatalf("failure %d: %+v, want alert only at 5", i+1, got)
		}
	}
}

func TestMailOutageRepeatedRecoveryBoundsHistory(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	down := false
	tr.SetBackendDownCheck(func() bool { return down })
	for range 2 {
		down = false
		for range slowBruteMaxTimesPerIP {
			tr.Record(capIP, capOwn)
		}
		down = true
		tr.Record("192.0.2.90", capOwn)
	}
	if n := len(tr.ips[capIP].outageAccounts[capOwn]); n != slowBruteMaxTimesPerIP {
		t.Fatalf("kept %d outage attempts for a mailbox", n)
	}
	clock.advance(tr.window + time.Second)
	tr.Purge()
	if f := compromiseFinding(tr.RecordSuccess(capIP, capOwn)); f != nil {
		t.Fatalf("expired outage evidence: %+v", f)
	}
}

func TestGoodSourceAliasCapSharesSuppression(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	establishOfficeStanding(tr, clock, capIP, capOwn)
	for range 50 {
		tr.Record(capIP, capOwn)
	}
	var out []alert.Finding
	for _, ip := range []string{"::ffff:" + capIP, capIP} {
		out = append(out, tr.Record(ip, capOwn)...)
	}
	if n := countChecks(out, "mail_bruteforce"); n != 1 {
		t.Fatalf("blocks across address spellings = %d, want one", n)
	}
}

func TestMailAuthSocketDiagnostic(t *testing.T) {
	if !isMailAuthBackendError("dovecot: auth: Error: connect(/usr/local/cpanel/var/cpdoveauthd.sock) failed: Connection refused") {
		t.Fatal("socket diagnostic with parenthesized path ignored")
	}
}

// A reader may see the probe up, then wait on standing while the other
// reader observes the outage. Its delayed write must not refill spray memory.
func TestAuthOutageConcurrentSprayFailure(t *testing.T) {
	d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
	standing := newLoginStanding(clock.Now)
	d.mailAuthTracker.SetLoginStanding(standing)
	checked := make(chan struct{})
	d.mailAuthTracker.SetBackendDownCheck(func() bool { close(checked); return false })
	d.smtpAuthTracker.SetBackendDownCheck(func() bool { return true })
	standing.mu.Lock()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		d.mailAuthTracker.RecordObserved(capIP, capOwn, trustedMailObs)
	}()
	<-checked
	d.smtpAuthTracker.Record("192.0.2.90", capOwn)
	standing.mu.Unlock()
	<-finished
	if got := sprayEvidence(d, capIP); len(got) != 0 {
		t.Fatalf("outage evidence restored: %v", got)
	}
}

// Dovecot repeats a rejected login name after its own fields. The name must
// not read as a diagnostic.
func TestQuotedLoginNameIsNoOutage(t *testing.T) {
	const prefix = "Dec 27 10:00:00 host dovecot[812]: "
	for _, line := range []string{
		"auth: Info: login(?,203.0.113.5,<abc>): Username character disallowed by auth_username_chars: 0x29 (username: x): Temporary authentication failure)",
		"auth-worker(813): Info: sql(x,203.0.113.5,<abc>): rejected login x): Internal error",
		"auth: Info: login(?,203.0.113.5,<abc>): Username character disallowed by auth_username_chars: 0x2c (username: x,192.0.2.7): Temporary authentication failure)",
		"auth-worker(813): Info: sql(x,192.0.2.7): internal error,203.0.113.5,<abc>): unknown user",
		"auth-worker(813): Info: sql(x,192.0.2.7): internal error): unknown user",
		"auth-worker(813): Info: sql(x,192.0.2.7): internal error,203.0.113.5,master,<abc>): unknown user",
		"auth: Info: sql(x): Temporary authentication failure): unknown user",
		"auth: Error: login(x): failed to connect to cpdoveauthd.sock,203.0.113.5): unknown user",
		"auth: Error: login(?): invalid username: x,192.0.2.7): Temporary authentication failure",
		"auth-worker(813): Warning: pam(?,master,<abc>): rejected login x,2001:db8::5,master,<abc>): Internal error",
		"auth-worker(813): Error: pam(?): Password mismatch (given password: x,::ffff:192.0.2.5): Connection refused)",
		"auth-worker(x): Internal error,203.0.113.5)<1><abc>: unknown user",
		"auth-worker(x): Internal error,203.0.113.5): unknown user",
		"auth-worker(813): Error: invalid username (username: x,192.0.2.7): Internal error)",
		"auth: Error: invalid username: login(x,203.0.113.5): Temporary authentication failure",
		"auth-worker(813): Error: pam(?,203.0.113.5): unknown user,192.0.2.7): Internal error",
		"auth-worker(813): Info: pam(x): internal error",
		"auth-worker(813): Error: conn unix:auth-worker (pid=11,uid=97): auth-worker<1>: pam(?): rejected login x,192.0.2.7): Internal error",
	} {
		if isMailAuthBackendError(prefix + line) {
			t.Errorf("a login name reads as an outage: %s", line)
		}
	}
	for _, fields := range []string{
		"own@example.com,203.0.113.5,<abc>", "own@example.com,2001:db8::5",
		"own@example.com,203.0.113.5,master,<abc>", "own@example.com",
		"own@example.com,::ffff:192.0.2.5,master", "own@example.com,<abc>", "own@example.com,master,<abc>",
	} {
		if !isMailAuthBackendError(prefix + "auth: Error: login(" + fields + "): Temporary authentication failure") {
			t.Errorf("a real backend failure is no longer recognised: %s", fields)
		}
	}
}
