package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/store"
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

func TestHistoricalMailReplayKeepsLiveCustomerStanding(t *testing.T) {
	const live, historical = "192.0.2.61", "192.0.2.62"
	d := New(sprayTestConfig("enforce"), nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d.knownCustomers.NoteTrusted(live, knownCustomerSMTP, "live@example.com", time.Now(), serviceLog)
	d.logReplay = newLogReplay()
	old := time.Now().Add(-24 * time.Hour)
	replayClock.Store(&old)
	defer replayClock.Store(nil)
	h := d.mailTrackersAt(old)
	if h == d {
		t.Fatal("old mail used the live trackers")
	}
	h.knownCustomers.NoteTrusted(historical, knownCustomerSMTP, "past@example.com", old, serviceLog)
	replayClock.Store(nil)
	if !checks.CustomerStanding(live) || checks.CustomerStanding(historical) {
		t.Fatal("historical replay replaced the live block paths' customer lookup")
	}
}

func TestMailSprayCustomerAdvisoryAcrossRestart(t *testing.T) {
	const ip = "192.0.2.61"
	m, clock := newCustomerSpray(ip)
	wantNoVerdict(t, m.Failure(ip, "a@example.com", mailboxExists))
	wantRule(t, m.Failure(ip, "b@example.com", mailboxExists), sprayRuleBreadth, false)
	m = restartSpray(t, m, clock)
	customer := true
	m.SetCustomerStanding(func(string) bool { return customer })
	clock.advance(m.cfg.Suppression + time.Minute)
	wantNoVerdict(t, m.Failure(ip, "b@example.com", mailboxExists))
	wantRule(t, m.Failure(ip, "c@example.com", mailboxExists), sprayRuleBreadth, false)
	m = restartSpray(t, m, clock)
	m.SetCustomerStanding(func(string) bool { return customer })
	wantNoVerdict(t, m.Failure(ip, "d@example.com", mailboxExists))

	// Revocation ends the exemption. A report must not silence an
	// enforceable failure, even inside the report's suppression period.
	customer = false
	v := m.Failure(ip, "a@example.com", mailboxExists)
	wantRule(t, v, sprayRuleBreadth, true)
	if v.BlockTTL != m.cfg.BlockTTL || !m.blocks[ip].Equal(clock.Now().Add(m.cfg.BlockTTL)) {
		t.Fatalf("block after revocation = %+v, markers = %v", v, m.blocks)
	}
	wantNoVerdict(t, m.Failure(ip, "e@example.com", mailboxExists))
}

// Older state kept each IPv6 address separately. The last advisory's
// timestamp and mailbox count must stay together when the /64 is restored.
func TestMailSprayCustomerRestoresLastAdvisory(t *testing.T) {
	const ip = "2001:db8:2::1"
	m, clock := newCustomerSpray(ip)
	early, late := clock.Now().Add(-4*time.Hour), clock.Now().Add(-2*time.Hour)
	row := func(at time.Time, mailbox string, count int) store.MailSprayIP {
		return store.MailSprayIP{
			LastSeen: at, ObservedAt: at, ObservedNames: count,
			Failed: map[string]store.MailSprayFailure{mailbox: {First: at, Last: at, Count: 1}},
		}
	}
	loadSpraySnapshot(t, m, store.MailSprayState{IPs: map[string]store.MailSprayIP{
		ip: row(early, "a@example.com", 4), "2001:db8:2::2": row(late, "b@example.com", 2),
	}})
	wantNoVerdict(t, m.Failure(ip, "a@example.com", mailboxExists))
	wantRule(t, m.Failure(ip, "c@example.com", mailboxExists), sprayRuleBreadth, false)
}

func TestMailSprayCustomerReportDoesNotReplaceBlockSuppression(t *testing.T) {
	const ip = "2001:db8:2::1"
	m, clock := newTestSpray(markerSprayConfig())
	now := clock.Now()
	if err := m.Load(func(visit func(store.MailSprayState)) error {
		for _, advisory := range []bool{true, false} {
			visit(store.MailSprayState{IPs: map[string]store.MailSprayIP{ip: {
				Failed:  map[string]store.MailSprayFailure{"a@example.com": {First: now, Last: now, Count: 1}},
				Sources: map[string]store.MailSpraySource{ip: {SuppressedUntil: now.Add(time.Minute), AdvisoryOnly: advisory}},
			}}})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantNoVerdict(t, m.Failure(ip, "b@example.com", mailboxExists))
	clock.advance(time.Minute)
	wantRule(t, m.Failure(ip, "b@example.com", mailboxExists), sprayRuleBreadth, true)
}

func TestCustomerMailSlowBlockAlongsideAdvisory(t *testing.T) {
	const ip = "203.0.113.67"
	for _, protocol := range []string{"smtp", "imap"} {
		t.Run(protocol, func(t *testing.T) {
			cfg := sprayTestConfig("enforce")
			cfg.Thresholds.MailSprayBreadthMailboxes = slowBruteWalkAccounts
			d, clock := newPairingDaemon(t, cfg)
			t.Cleanup(func() { checks.SetCustomerStanding(nil) })
			d.mailSpray.SetCustomerStanding(d.knownCustomers.hasStanding)
			d.knownCustomers.NoteTrusted(ip, knownCustomerSMTP, "office@example.com", clock.Now(), serviceLog)
			var findings []alert.Finding
			check := "mail_bruteforce"
			for i := range slowBruteWalkAccounts {
				clock.advance(8 * time.Minute)
				if protocol == "smtp" {
					check = "smtp_bruteforce"
					src := smtpLoginSources["postfix"]
					findings = append(findings, src.feed(d, clock, src.failure(ip, walkedMailbox(i))...)...)
				} else {
					findings = append(findings, feed(d, clock, makeDovecotFailLine("imap", ip, walkedMailbox(i)))...)
				}
			}
			block, _ := findingByCheck(findings, check)
			advice, _ := findingByCheck(findings, "mail_bruteforce_suspected")
			if countChecks(findings, check) != 1 || block.Severity != alert.Critical || !strings.Contains(block.Message, "across") ||
				block.BlockTTL != 0 || countChecks(findings, "mail_bruteforce_suspected") != 1 || advice.Severity != alert.High ||
				!strings.Contains(advice.Message, "customer address, not blocked") || len(d.mailSpray.blocks) != 0 {
				t.Fatalf("want one ordinary slow block and one breadth advisory, got %+v and markers %v", findings, d.mailSpray.blocks)
			}
		})
	}
}

// A login can arrive between detection and dispatch, or while the
// firewall is down. Only failures with independent grounds still block.
func TestCustomerMailSprayWaitingForDispatch(t *testing.T) {
	const ip = "203.0.113.68"
	for _, protocol := range []string{"smtp", "imap"} {
		for _, path := range []string{"fresh", "parked", "retry", "also fast", "repeat"} {
			t.Run(protocol+"/"+path, func(t *testing.T) {
				d, cfg, blocker, _ := customerBlockSetup(t)
				t.Cleanup(func() { checks.SetCustomerStanding(nil) })
				m, clock := newTestSpray(markerSprayConfig())
				m.SetCustomerStanding(d.knownCustomers.hasStanding)
				mail, smtp := newTestMailTracker(t, clock), newTestTracker(t, clock)
				mail.SetSpray(m)
				smtp.SetSpray(m)
				record, threshold := mail.RecordObserved, mail.perIPThreshold
				if protocol == "smtp" {
					record, threshold = smtp.RecordObserved, smtp.perIPThreshold
				}
				switch path {
				case "repeat":
					sprayBlock(t, m, ip)
					clock.advance(8 * 24 * time.Hour)
				case "also fast":
					for range threshold - 1 {
						record(ip, "a@example.com", trustedMailObs)
					}
				default:
					record(ip, "a@example.com", trustedMailObs)
				}
				batch := record(ip, "b@example.com", trustedMailObs)
				if len(batch) != 1 || batch[0].BlockTTL != m.cfg.BlockTTL {
					t.Fatalf("want a spray block before the login, got %+v", batch)
				}
				switch path {
				case "parked":
					if err := d.store.AppendPendingFindings(batch); err != nil {
						t.Fatal(err)
					}
					var err error
					batch, err = d.store.TakePendingFindings()
					if err != nil || len(batch) != 1 {
						t.Fatalf("parked findings = %+v, error %v", batch, err)
					}
				case "retry":
					checks.SetIPBlocker(nil)
					checks.AutoBlockIPs(cfg, batch)
					checks.SetIPBlocker(blocker)
					batch = nil
				}
				d.knownCustomers.NoteTrusted(ip, knownCustomerCpanel, "alice", time.Now(), serviceLog)
				actions := checks.AutoBlockIPs(cfg, batch)
				if path == "also fast" || path == "repeat" {
					if len(blocker.calls) != 1 || blocker.calls[0].ttl != cfg.BlockExpiryDuration() {
						t.Fatalf("want an ordinary block, got %+v", blocker.calls)
					}
					return
				}
				advice, ok := findingByCheck(append(batch, actions...), "mail_bruteforce_suspected")
				if len(blocker.calls) != 0 || !ok || advice.Severity != alert.High || advice.BlockTTL != 0 ||
					!strings.Contains(advice.Message, "customer address, not blocked") {
					t.Fatalf("wanted only an advisory, got calls %+v and advisory %+v", blocker.calls, advice)
				}
				if d.knownCustomers.Revoke("alice") != 1 || checks.CustomerStanding(ip) {
					t.Fatal("address retained standing after revocation")
				}
				checks.AutoBlockIPs(cfg, nil)
				if len(blocker.calls) != 0 {
					t.Fatal("declined spray stayed in the queue")
				}
			})
		}
	}
}

func TestMailSprayBreadthUsesOneStandingDecision(t *testing.T) {
	const ip = "192.0.2.62"
	m, _ := newTestSpray(markerSprayConfig())
	wantNoVerdict(t, m.Failure(ip, "a@example.com", mailboxExists))
	// A login can happen between two lookups. Breadth should never
	// produce an ordinary block by mixing different standing decisions.
	calls := 0
	m.SetCustomerStanding(func(string) bool {
		calls++
		return calls > 1
	})
	v := m.Failure(ip, "b@example.com", mailboxExists)
	wantRule(t, v, sprayRuleBreadth, true)
	if calls != 1 || v.BlockTTL != m.cfg.BlockTTL {
		t.Fatalf("%d lookups, verdict = %+v, want one decision and a spray block", calls, v)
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
