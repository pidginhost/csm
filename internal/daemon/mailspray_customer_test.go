package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// newCustomerSpray is an enforce mode spray memory with the default block
// length in which only customer has standing.
func newCustomerSpray(customer string) (*mailSpray, *staticClock) {
	m, clock := newTestSpray(markerSprayConfig())
	m.SetCustomerStanding(func(ip string) bool { return ip == customer })
	return m, clock
}

// A busy office with old saved passwords on two mailboxes is reported, not
// blocked, and leaves no block marker. It is reported again only when more
// mailboxes fail.
func TestMailSprayBreadthAdvisesForCustomers(t *testing.T) {
	const office, stranger = "192.0.2.10", "192.0.2.11"
	for _, mode := range []sprayMode{sprayEnforce, sprayObserve} {
		m, clock := newCustomerSpray(office)
		cfg := m.cfg
		cfg.Mode = mode
		m.SetConfig(cfg)
		wantNoVerdict(t, m.Failure(office, "a@example.com", mailboxExists))
		v := m.Failure(office, "b@example.com", mailboxExists)
		wantRule(t, v, sprayRuleBreadth, false)
		if v.BlockTTL != 0 || len(m.blocks) != 0 {
			t.Fatalf("an advisory left a block: %v, %v", v.BlockTTL, m.blocks)
		}
		for range 20 {
			clock.advance(2 * time.Hour)
			wantNoVerdict(t, m.Failure(office, "a@example.com", mailboxExists))
			wantNoVerdict(t, m.Failure(office, "b@example.com", mailboxExists))
		}
		wantRule(t, m.Failure(office, "c@example.com", mailboxExists), sprayRuleBreadth, false)

		m.Failure(stranger, "a@example.com", mailboxExists)
		wantRule(t, m.Failure(stranger, "b@example.com", mailboxExists), sprayRuleBreadth, true)
	}
}

// A missing name counts for a customer only as one more failing mailbox, as
// it does for an address with aged trust.
func TestMailSprayMissingMailboxCountsAsBreadthForCustomers(t *testing.T) {
	const office = "192.0.2.10"
	m, _ := newCustomerSpray(office)
	corroborate(t, m, "nobody@example.com")
	wantNoVerdict(t, m.Failure(office, "nobody@example.com", mailboxMissing))
	wantRule(t, m.Failure(office, "a@example.com", mailboxExists), sprayRuleBreadth, false)
	wantRule(t, m.Failure("192.0.2.11", "nobody@example.com", mailboxMissing), sprayRuleMissingMailbox, true)
}

// An address blocked for spraying before it earned standing guessed first
// and logged in later: it is blocked again, for the ordinary length.
func TestMailSprayRepeatStillBlocksCustomers(t *testing.T) {
	const ip = "192.0.2.10"
	m, clock := newTestSpray(markerSprayConfig())
	sprayBlock(t, m, ip)
	end := m.blocks[ip]
	m.SetCustomerStanding(func(string) bool { return true })
	clock.advance(8 * 24 * time.Hour)
	v := m.Failure(ip, "a@example.com", mailboxExists)
	wantRule(t, v, sprayRuleRepeat, true)
	if v.BlockTTL != 0 || !m.blocks[ip].Equal(end) {
		t.Fatalf("BlockTTL = %v, marker %v; want the ordinary length and the first marker %v", v.BlockTTL, m.blocks[ip], end)
	}
}

// A login that completes a guess still blocks a customer's address, for the
// ordinary length.
func TestMailSprayCompromiseBlocksCustomersForOrdinaryLength(t *testing.T) {
	const ip = "192.0.2.10"
	m, _ := newCustomerSpray(ip)
	corroborate(t, m, "nobody@example.com")
	m.Failure(ip, "nobody@example.com", mailboxMissing)
	clean, v := m.Success(ip, "c@example.com")
	wantRule(t, v, sprayRuleCompromise, true)
	if clean || v.BlockTTL != 0 || len(m.blocks) != 0 {
		t.Fatalf("clean = %v, BlockTTL = %v, markers = %v", clean, v.BlockTTL, m.blocks)
	}
}

func TestMailSprayCustomerFinding(t *testing.T) {
	v := &sprayVerdict{Rule: sprayRuleBreadth, Targets: []string{"a@example.com", "b@example.com"}}
	for _, mode := range []sprayMode{sprayEnforce, sprayObserve} {
		f := sprayFinding(protoSMTP, "192.0.2.10", v, mode, standingBase)
		if f.Check != "mail_bruteforce_suspected" || f.Severity != alert.High || f.BlockTTL != 0 {
			t.Fatalf("finding = %+v", f)
		}
		want := "Suspected SMTP password spray from 192.0.2.10: failed logins on 2 mailboxes it has no trusted login for (customer address, not blocked)"
		if f.Message != want {
			t.Fatalf("message = %q, want %q", f.Message, want)
		}
		if strings.Contains(f.Details, "bserve mode") || !strings.Contains(f.Details, "a@example.com") {
			t.Fatalf("details = %q", f.Details)
		}
	}
}

// A new daemon gives its spray memory and the block paths the standing its
// known customers hold. The memory of mail log files any local user can
// write never asks.
func TestCustomerStandingWired(t *testing.T) {
	const office, stranger = "203.0.113.64", "203.0.113.65"
	d := New(sprayTestConfig("enforce"), nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	if checks.CustomerStanding(office) {
		t.Fatal("setup: the address has standing before it logged in")
	}
	d.knownCustomers.NoteTrusted(office, knownCustomerSMTP, "boss@example.com", time.Now(), syslogFed)
	if !checks.CustomerStanding(office) || checks.CustomerStanding(stranger) || checks.CustomerStanding("not an address") {
		t.Fatal("the block paths do not see the daemon's standing")
	}
	for _, tc := range []struct {
		m     *mailSpray
		ip    string
		block bool
	}{{d.mailSpray, office, false}, {d.mailSpray, stranger, true}, {d.fileMailSpray, office, true}} {
		tc.m.Failure(tc.ip, "a@example.com", mailboxExists)
		wantRule(t, tc.m.Failure(tc.ip, "b@example.com", mailboxExists), sprayRuleBreadth, tc.block)
	}
}

// The daemon's own standing feeds the spray memory. An office that logged in
// first is only reported, the fast rule still blocks it, a slow guesser that
// never logged in is blocked, and one whose login followed its guesses gets
// no standing from it.
func TestSMTPSprayCustomerEpisodes(t *testing.T) {
	const office, guesser, late = "203.0.113.61", "203.0.113.62", "203.0.113.63"
	d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
	d.smtpAuthTracker.SetKnownCustomers(d.knownCustomers)
	d.smtpAuthTracker.SetLoginStanding(newLoginStanding(clock.Now))
	d.mailSpray.SetCustomerStanding(d.knownCustomers.hasStanding)
	src := smtpLoginSources["postfix"]
	blocked := func(ip, mailbox string) (alert.Finding, bool) {
		clock.advance(time.Hour)
		got := src.feed(d, clock, src.failure(ip, mailbox)...)
		if f, ok := findingByCheck(got, "smtp_bruteforce"); ok {
			return f, true
		}
		f, _ := findingByCheck(got, "mail_bruteforce_suspected")
		return f, false
	}

	src.feed(d, clock, src.login(office, "boss@example.com")...)
	if !d.knownCustomers.hasStanding(office) {
		t.Fatal("setup: the login earned no standing")
	}
	var advised alert.Finding
	for i := range 3 {
		f, block := blocked(office, walkedMailbox(i))
		if block {
			t.Fatalf("office blocked for stale passwords: %+v", f)
		}
		if f.Check != "" {
			advised = f
		}
	}
	if !strings.Contains(advised.Message, "customer address, not blocked") {
		t.Fatalf("office advisory = %+v", advised)
	}

	for i := range 2 {
		if f, block := blocked(guesser, walkedMailbox(i)); block != (i == 1) {
			t.Fatalf("slow guesser after %d mailboxes: blocked %v, %+v", i+1, block, f)
		} else if block && f.BlockTTL != 720*time.Hour {
			t.Fatalf("slow guesser BlockTTL = %v, want 720h", f.BlockTTL)
		}
	}

	for i := range 2 {
		blocked(late, walkedMailbox(i))
	}
	src.feed(d, clock, src.login(late, "own@example.com")...)
	if d.knownCustomers.hasStanding(late) {
		t.Fatal("a login after guessing earned standing")
	}
	if f, block := blocked(late, walkedMailbox(2)); !block || f.BlockTTL != 720*time.Hour {
		t.Fatalf("a login after guessing excused the address: %+v", f)
	}

	fast := false
	for range d.smtpAuthTracker.perIPThreshold {
		f, ok := findingByCheck(src.feed(d, clock, src.failure(office, walkedMailbox(0))...), "smtp_bruteforce")
		if ok {
			fast = true
			if f.BlockTTL != 0 {
				t.Fatalf("customer burst BlockTTL = %v, want the ordinary length", f.BlockTTL)
			}
		}
	}
	if !fast {
		t.Fatalf("%d fast failures did not block a customer address", d.smtpAuthTracker.perIPThreshold)
	}
}
