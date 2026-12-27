package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const (
	capIP  = "203.0.113.5"
	capOwn = "own@example.com"
)

func abortedLogin(tr *mailAuthTracker, attempts int) []alert.Finding {
	line := fmt.Sprintf("imap-login: Login aborted: Connection closed (auth failed, %d attempts in 9 secs): user=<%s>, rip=%s", attempts, capOwn, capIP)
	return recordDovecotFailure(tr, capIP, capOwn, line, sprayMailbox{name: capOwn}, alert.Observation{})
}

// Dovecot charges every attempt of a connection to its last login name, so
// failures on an address's own mailbox can be guesses on others.
func TestOwnMailboxCannotExcuseUnboundedGuessing(t *testing.T) {
	for name, prepare := range map[string]func(*mailAuthTracker, *staticClock){
		"no prior login": func(*mailAuthTracker, *staticClock) {},
		"established":    func(tr *mailAuthTracker, clock *staticClock) { establishGoodSource(tr, clock, capIP, capOwn) },
	} {
		for _, loginsPerConnection := range []int{0, 20} {
			t.Run(fmt.Sprintf("%s, %d logins", name, loginsPerConnection), func(t *testing.T) {
				clock := &staticClock{t: standingBase}
				tr, _ := newStandingMailTracker(t, clock)
				prepare(tr, clock)
				var out []alert.Finding
				for range 200 {
					for range loginsPerConnection {
						tr.RecordSuccess(capIP, capOwn)
					}
					out = append(out, abortedLogin(tr, 20)...)
					clock.advance(20 * time.Second)
				}
				if f := findCheck(out, "mail_bruteforce"); f == nil || f.Severity != alert.Critical || f.SourceIP != capIP {
					t.Fatalf("4000 attempts in 67 minutes: %+v, want a block", out)
				}
			})
		}
	}
}

// The limit is ten times the threshold of 5, on one mailbox in one window.
func TestGoodSourceKeepsItsExemptionUpToTheCap(t *testing.T) {
	for name, tc := range map[string]struct {
		logins   int
		advisory bool
	}{
		"established":       {0, true},
		"success dominance": {51, false},
	} {
		t.Run(name, func(t *testing.T) {
			clock := &staticClock{t: standingBase}
			tr := newTestMailTracker(t, clock)
			establishGoodSource(tr, clock, capIP, capOwn)
			for range tc.logins {
				tr.RecordSuccess(capIP, capOwn)
			}
			var out []alert.Finding
			for range 50 {
				out = append(out, tr.Record(capIP, capOwn)...)
			}
			if findCheck(out, "mail_bruteforce") != nil || (findCheck(out, "mail_bruteforce_suspected") != nil) != tc.advisory {
				t.Fatalf("50 failures: %+v, want advisory %v and no block", out, tc.advisory)
			}
			if out = tr.Record(capIP, capOwn); findCheck(out, "mail_bruteforce") == nil || findCheck(out, "mail_bruteforce_suspected") != nil {
				t.Fatalf("51st failure: %+v, want only a block", out)
			}
		})
	}
}

func TestGoodSourceCapCountsEveryAddressSpelling(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	alias := "::ffff:" + capIP
	tr.RecordSuccess(alias, capOwn)
	establishGoodSource(tr, clock, capIP, capOwn)
	for range 26 {
		tr.Record(capIP, capOwn)
	}
	var out []alert.Finding
	for range 25 {
		out = append(out, tr.Record(alias, capOwn)...)
	}
	if findCheck(out, "mail_bruteforce") == nil {
		t.Fatalf("51 failures under two spellings: %+v, want a block", out)
	}
}

// The slow path also excuses a good source. Past the cap it must not call the
// address misconfigured beside the block; with the fast path off there is no cap.
func TestGoodSourceCapInSlowPath(t *testing.T) {
	boxes := []string{capOwn, "two@example.com", "three@example.com"}
	for _, tc := range []struct {
		threshold int
		want      string
		never     string
	}{
		{5, "mail_bruteforce", "mail_bruteforce_suspected"},
		{0, "mail_bruteforce_suspected", "mail_bruteforce"},
	} {
		clock := &staticClock{t: standingBase}
		// No suppression: every failure past a threshold reports.
		tr := newMailAuthTracker(tc.threshold, 8, 12, 10*time.Minute, 0, 60, 6*time.Hour, 20000, clock.Now)
		establishOfficeStanding(tr, clock, capIP, boxes...)
		recordMail(tr, capIP, boxes...)
		var out []alert.Finding
		for range 57 {
			out = tr.Record(capIP, capOwn)
		}
		if findCheck(out, tc.want) == nil || findCheck(out, tc.never) != nil {
			t.Errorf("threshold %d, 60th failure: %+v, want %s and no %s", tc.threshold, out, tc.want, tc.never)
		}
	}
}

func TestGoodSourceBelowCapOrDuringOutageIsNotBlocked(t *testing.T) {
	clock := &staticClock{t: standingBase}
	tr := newTestMailTracker(t, clock)
	establishGoodSource(tr, clock, capIP, capOwn)
	for minute := range 24 * 60 { // a phone retries an old password beside a working laptop
		if minute%60 == 0 {
			tr.RecordSuccess(capIP, capOwn)
		}
		if f := findCheck(tr.Record(capIP, capOwn), "mail_bruteforce"); f != nil {
			t.Fatalf("one failure a minute was blocked: %+v", f)
		}
		clock.advance(time.Minute)
	}
	tr.SetBackendDownCheck(func() bool { return true })
	for range 200 {
		if out := tr.Record(capIP, capOwn); findCheck(out, "mail_bruteforce") != nil {
			t.Fatalf("an outage past the cap was blocked: %+v", out)
		}
	}
}

// An outage fails every login whatever the password, so its failures cannot
// use up what earlier good logins excuse once the backend works again.
func TestOutageFailuresDoNotUseUpTheCap(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T, *staticClock) *mailAuthTracker{
		"established good source": func(t *testing.T, clock *staticClock) *mailAuthTracker {
			tr := newTestMailTracker(t, clock)
			establishGoodSource(tr, clock, capIP, capOwn)
			return tr
		},
		"login standing": func(t *testing.T, clock *staticClock) *mailAuthTracker {
			tr, standing := newStandingMailTracker(t, clock)
			earnStanding(t, standing, capIP, capOwn)
			return tr
		},
	} {
		t.Run(name, func(t *testing.T) {
			clock := &staticClock{t: standingBase}
			tr := prepare(t, clock)
			for range 30 { // the outage before the probe sees it
				tr.Record(capIP, capOwn)
				clock.advance(time.Second)
			}
			down := true
			tr.SetBackendDownCheck(func() bool { return down })
			for range 60 {
				tr.Record(capIP, capOwn)
				clock.advance(time.Second)
			}
			down = false
			var out []alert.Finding
			for range 50 {
				out = append(out, tr.Record(capIP, capOwn)...)
			}
			if f := findCheck(out, "mail_bruteforce"); f != nil {
				t.Fatalf("50 failures after the outage were blocked: %+v", f)
			}
			if out = tr.Record(capIP, capOwn); findCheck(out, "mail_bruteforce") == nil {
				t.Fatalf("51st failure after the outage: %+v, want a block", out)
			}
		})
	}
}
