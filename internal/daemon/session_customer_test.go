package daemon

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// A webmail or cPanel login follows the rule of a mail login: an address
// that guessed mail passwords first and logged in later is no customer. One
// stale device does not count as guessing, and standing the address already
// had is renewed.
func TestSessionLoginAfterMailGuessesEarnsNoStanding(t *testing.T) {
	resetPurgeTrackerState()
	t.Cleanup(resetPurgeTrackerState)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	const ip, own = "203.0.113.70", "own@example.com"
	type failure struct {
		mailbox string
		exist   mailboxExistence
	}
	two := []failure{{"a@example.com", mailboxExists}, {"b@example.com", mailboxExists}}
	for _, tc := range []struct {
		name             string
		failed           []failure
		revoked          string
		standing         bool
		webmail, account bool
	}{
		{name: "no failures", webmail: true, account: true},
		{name: "one stale device", failed: two[:1], webmail: true, account: true},
		{name: "one unknown mailbox", failed: []failure{{"other@example.com", mailboxExistenceUnknown}}, webmail: true, account: true},
		{name: "two mailboxes", failed: two},
		{name: "a missing mailbox", failed: []failure{{"nobody@example.com", mailboxMissing}}},
		{name: "no mailbox named", failed: []failure{{"", mailboxExistenceUnknown}}},
		{name: "its own mailbox", failed: []failure{{own, mailboxExists}}, account: true},
		{name: "hosting account used for mail", failed: []failure{{"alice", mailboxExists}}, webmail: true},
		{name: "same mailbox with another separator", failed: []failure{{"own+example.com", mailboxExists}}, account: true},
		{name: "revoked hosting account after release", revoked: "alice", webmail: true},
		{name: "revoked mailbox alias after release", revoked: "own%example.com.", account: true},
		{name: "standing before the failures", failed: two, standing: true, webmail: true, account: true},
	} {
		for service, want := range map[string]bool{"webmaild": tc.webmail, "cpaneld": tc.account} {
			t.Run(tc.name+"/"+service, func(t *testing.T) {
				cfg := sprayTestConfig("enforce")
				d := New(cfg, nil, nil, "")
				at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
				clock := &staticClock{t: at.Add(-time.Minute)}
				d.knownCustomers.now, d.mailSpray.now = clock.Now, clock.Now
				if tc.standing {
					d.knownCustomers.NoteTrusted(ip, knownCustomerWebmail, own, at.Add(-24*time.Hour), serviceLog)
				}
				for _, f := range tc.failed {
					d.mailSpray.Failure(ip, f.mailbox, f.exist)
				}
				if tc.revoked != "" {
					d.mailSpray.RevokeTrust(ip, tc.revoked)
					d.mailSpray.Forget(ip)
				}
				clock.advance(time.Minute)
				name := own
				if service == "cpaneld" {
					name = "alice"
				}
				r, addr, ok := parseSessionNew(sessionNewLine(service, ip, name))
				if !ok {
					t.Fatal("setup: the session line was not read")
				}
				d.noteSessionCustomer(r, addr, cfg)
				if got := d.knownCustomers.hasStanding(ip); got != want {
					t.Errorf("standing = %v, want %v", got, want)
				}
				if got := checks.CustomerStanding(ip); got != want {
					t.Errorf("standing for block decisions = %v, want %v", got, want)
				}
				if hit, found := d.knownCustomers.Lookup(ip); !found || !hit.At.Equal(at) {
					t.Errorf("block summaries lost the login: %+v, %v", hit, found)
				}
				if got := d.trustedMailLoginSince(ip, at); got != want {
					t.Errorf("login renewed the trusted history = %v, want %v", got, want)
				}
			})
		}
	}
}

// Only direct cpsrvd sessions qualify as cPanel logins. A direct login
// after guesses is still a real login for the block summary.
func TestCpsrvdLoginAfterGuessesKeepsSummary(t *testing.T) {
	const ip = "192.0.2.75"
	cfg := sprayTestConfig("observe")
	d := New(cfg, nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	line := strings.Replace(sessionNewLine("cpaneld", ip, "alice"), "[cpaneld]", "[cpsrvd]", 1)
	r, addr, ok := parseSessionNew(line)
	if !ok {
		t.Fatal("cpsrvd login not parsed")
	}
	d.knownCustomers.now = func() time.Time { return r.At }
	d.mailSpray.now = func() time.Time { return r.At.Add(-time.Minute) }
	d.mailSpray.Failure(ip, "nobody@example.com", mailboxMissing)
	d.noteSessionCustomer(r, addr, cfg)
	noStanding(t, d.knownCustomers, ip)
	if d.trustedMailLoginSince(ip, r.At) {
		t.Error("rejected session granted a reputation exemption")
	}
	if hit := mustLookup(t, d.knownCustomers, ip); hit.Kind != knownCustomerCpanel || hit.Account != "alice" || !hit.At.Equal(r.At) {
		t.Errorf("wrong login summary: %+v", hit)
	}
}

// A reader can finish the line it claimed after the periodic saver
// observed shutdown. Its checkpoint survives, so the failure must too.
func TestSessionAfterShutdownSeesFinalMailFailure(t *testing.T) {
	openStoreForTest(t)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	const ip, mailbox = "203.0.113.74", "alice@example.com"
	cfg := sprayTestConfig("enforce")
	d, clock := newPairingDaemon(t, cfg)
	d.persistMailSpray()
	d.mailSpray.Failure(ip, mailbox, mailboxExists)
	d.flushPendingAlertsOnShutdown()

	next, restarted := newPairingDaemon(t, cfg)
	restarted.t = clock.Now().Add(time.Minute)
	next.loadMailSpray()
	r, addr, ok := parseSessionNew(geoSessionLine(restarted.Now(), ip, mailbox))
	if !ok {
		t.Fatal("webmail login not parsed")
	}
	next.noteSessionCustomer(r, addr, cfg)
	noStanding(t, next.knownCustomers, ip)
	if next.trustedMailLoginSince(ip, r.At) {
		t.Error("session after the final failure granted a reputation exemption")
	}
	if failed, _ := next.mailSpray.FailedOn(ip, mailbox, 0); !failed {
		t.Error("shutdown dropped a failure from the mail reader")
	}
}

func checkDelayedSession(t *testing.T, d *Daemon, clock *staticClock, ip, mailbox string, at time.Time, want bool) *mailSpray {
	t.Helper()
	r, addr, ok := parseSessionNew(geoSessionLine(at, ip, mailbox))
	if !ok {
		t.Fatal("webmail login not parsed")
	}
	restored := restartSpray(t, d.mailSpray, clock)
	for _, m := range []*mailSpray{d.mailSpray, restored} {
		reader := &Daemon{knownCustomers: newKnownCustomers(clock.Now), mailSpray: m}
		reader.noteSessionCustomer(r, addr, d.currentCfg())
		if got := reader.knownCustomers.hasStanding(ip); got != want {
			t.Errorf("standing = %v, want %v, restarted = %v", got, want, m == restored)
		}
		if reader.trustedMailLoginSince(ip, at) != want || reader.trustedMailLoginSince(ip, at.Add(time.Second)) {
			t.Errorf("wrong trusted login time for session at %v, restarted = %v", at, m == restored)
		}
		if hit := mustLookup(t, reader.knownCustomers, ip); !hit.At.Equal(at) {
			t.Errorf("summary at %v, want %v", hit.At, at)
		}
		if m.TrustSize() != 0 {
			t.Error("session created mail trust")
		}
	}
	return restored
}

func TestDelayedSessionUsesLoginTimeForGuesses(t *testing.T) {
	const ip, mailbox = "203.0.113.72", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, tc := range []struct {
		name   string
		failed []time.Duration
		want   bool
	}{
		{"episode active at login", []time.Duration{-time.Minute}, false},
		{"at the episode boundary", []time.Duration{-10 * time.Minute}, false},
		{"episode over before login", []time.Duration{-11 * time.Minute}, true},
		{"same logged second", []time.Duration{time.Millisecond}, false},
		{"only later failures", []time.Duration{time.Minute}, true},
		{"earlier and later failures", []time.Duration{-time.Minute, time.Minute}, false},
		{"between episodes", []time.Duration{-11 * time.Minute, time.Minute}, true},
		{"between repeated failures", []time.Duration{-13 * time.Minute, -11 * time.Minute, time.Minute, 2 * time.Minute}, true},
		{"later episode after active failure", []time.Duration{-12 * time.Minute, -time.Minute, 12 * time.Minute}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("off"))
			at := clock.Now()
			for _, offset := range tc.failed {
				clock.t = at.Add(offset)
				d.mailSpray.Failure(ip, mailbox, mailboxExists)
			}
			clock.t = at.Add(time.Hour)
			checkDelayedSession(t, d, clock, ip, mailbox, at, tc.want)
		})
	}
}

// A later answer about the same name must not change whether it was
// a missing mailbox or a possible stale device at the time of login.
func TestDelayedSessionUsesMailboxStatusAtLogin(t *testing.T) {
	const ip, mailbox = "203.0.113.72", "other@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, tc := range []struct {
		name          string
		before, after mailboxExistence
		then, now     bool
	}{
		{"missing then exists", mailboxMissing, mailboxExists, false, true},
		{"unknown then missing", mailboxExistenceUnknown, mailboxMissing, true, false},
		{"exists then missing", mailboxExists, mailboxMissing, true, true},
	} {
		for _, delay := range []time.Duration{time.Minute, time.Hour} {
			t.Run(tc.name+"/"+delay.String(), func(t *testing.T) {
				d, clock := newPairingDaemon(t, sprayTestConfig("observe"))
				d.mailSpray.Failure(ip, mailbox, tc.before)
				at := clock.Now().Add(time.Minute)
				clock.t = at.Add(delay)
				d.mailSpray.Failure(ip, mailbox, tc.after)
				m := checkDelayedSession(t, d, clock, ip, "own@example.com", at, tc.then)
				if clean, _ := m.Success(ip, "own@example.com"); clean != tc.now {
					t.Errorf("current mail login clean = %v, want %v", clean, tc.now)
				}
			})
		}
	}
}

// Replay keeps each source's order. An older line can follow the most
// recent episode without taking its place in the saved history.
func TestDelayedSessionAfterOutOfOrderReplay(t *testing.T) {
	const ip, mailbox = "203.0.113.72", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d, clock := newPairingDaemon(t, sprayTestConfig("off"))
	at := clock.Now()
	recent := at.Add(-time.Minute)
	for _, failed := range []time.Time{recent, at.Add(-15 * time.Minute)} {
		clock.t = failed
		d.mailSpray.Failure(ip, mailbox, mailboxExists)
	}
	clock.t = at
	restored := checkDelayedSession(t, d, clock, ip, mailbox, at, false)
	for _, m := range []*mailSpray{d.mailSpray, restored} {
		if failed, since := m.FailedOn(ip, mailbox, 0); !failed || !since.Equal(recent) {
			t.Errorf("current episode = %v, %v, want the failure at %v", failed, since, recent)
		}
		if seen := m.Export().IPs[ip].LastSeen; !seen.Equal(recent) {
			t.Errorf("last seen at %v, want %v", seen, recent)
		}
	}
}

// A shorter spray window can start a new count for a name while its
// earlier failure still belongs to the slow login episode.
func TestDelayedSessionWithinLongerMailEpisode(t *testing.T) {
	const ip, mailbox = "203.0.113.72", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	cfg := sprayTestConfig("enforce")
	cfg.Thresholds.MailSprayWindowMin = 60
	cfg.Thresholds.MailBruteForceSlowWindowMin = 120
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%v", reverse), func(t *testing.T) {
			d, clock := newPairingDaemon(t, cfg)
			first, last := clock.Now(), clock.Now().Add(65*time.Minute)
			times := []time.Time{first, last}
			if reverse {
				times[0], times[1] = last, first
			}
			for _, failed := range times {
				clock.t = failed
				d.mailSpray.Failure(ip, mailbox, mailboxExists)
			}
			clock.t = last
			restored := checkDelayedSession(t, d, clock, ip, mailbox, first.Add(time.Minute), false)
			if count := restored.Export().IPs[ip].Failed[mailbox].Count; count != 1 {
				t.Errorf("spray count = %d, want only the recent failure", count)
			}
			if clean, v := restored.Success(ip, mailbox); !clean || v != nil {
				t.Errorf("an earlier spray window changed the current mail verdict: %v, %+v", clean, v)
			}
		})
	}
}

func TestSessionStandingSharesOnlyTheIPv6Prefix(t *testing.T) {
	const origin, peer, other = "2001:db8:1::1", "2001:db8:1::2", "2001:db8:1:1::1"
	const mailbox = "alice@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, prior := range []bool{false, true} {
		cfg := sprayTestConfig("enforce")
		d := New(cfg, nil, nil, "")
		at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
		clock := &staticClock{t: at.Add(-time.Minute)}
		k := d.knownCustomers
		k.now, d.mailSpray.now = clock.Now, clock.Now
		if prior {
			k.NoteTrusted(origin, knownCustomerIMAP, "other@example.com", at.Add(-time.Hour), syslogFed)
		}
		d.mailSpray.Failure(origin, mailbox, mailboxExists)
		clock.advance(time.Minute)
		for _, ip := range []string{peer, other} {
			r, addr, ok := parseSessionNew(geoSessionLine(at, ip, mailbox))
			if !ok {
				t.Fatal("webmail login not parsed")
			}
			d.noteSessionCustomer(r, addr, cfg)
			want := prior || ip == other
			account, held := k.Standing(netip.MustParseAddr(ip))
			if held != want || held && account != mailbox {
				t.Errorf("prior standing %v, login from %s: standing = %q, %v, want trusted %v", prior, ip, account, held, want)
			}
			if d.trustedMailLoginSince(ip, at) {
				t.Error("shared standing widened an address-specific reputation exemption")
			}
		}
	}
}

func sessionEximFailure(ip, account string, at time.Time) string {
	return strings.Replace(makeEximDovecotFailLine(ip, account), "2026-04-14 12:00:00", at.Format("2006-01-02 15:04:05.000 -0700"), 1)
}

// Repeated bursts must not grow the history without bound. Keep recent
// gaps until a delayed line supplies a failure inside one.
func TestDelayedSessionBetweenMailBursts(t *testing.T) {
	const ip, mailbox = "203.0.113.77", "alice@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("late=%v", late), func(t *testing.T) {
			cfg := sprayTestConfig("off")
			d, clock := newPairingDaemon(t, cfg)
			at := clock.Now().Add(-5 * time.Minute)
			obs := alert.Observation{Producer: string(checkpolicy.ProducerEximLog), ObservedAt: clock.Now()}
			const bursts = maxSprayPeriodsPerName + 5
			for i := bursts - 1; i >= 0; i-- {
				failed := clock.Now().Add(-time.Duration(i) * 20 * time.Minute)
				d.handleEximLine(sessionEximFailure(ip, mailbox, failed), obs, cfg)
			}
			want := maxSprayPeriodsPerName
			if late {
				d.handleEximLine(sessionEximFailure(ip, mailbox, at.Add(-5*time.Minute)), obs, cfg)
				want-- // The late attempt joins the two most recent bursts.
			}
			m := checkDelayedSession(t, d, clock, ip, mailbox, at, !late)
			periods := m.Export().IPs[ip].Failed[mailbox].Logged
			if len(periods) != want || periods[len(periods)-1].First != clock.Now().Add(-(bursts-1)*20*time.Minute).Unix() {
				t.Errorf("want %d periods back to the first failure, got %v", want, periods)
			}
		})
	}
}

// Closing the oldest gap must not extend an expired positive answer
// across a later attempt on a missing mailbox.
func TestDelayedSessionAfterExpiredMailboxAnswer(t *testing.T) {
	const ip, other = "203.0.113.77", "other@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	cfg := sprayTestConfig("observe")
	cfg.Thresholds.MailSprayWindowMin = 60
	cfg.Thresholds.MailBruteForceSlowWindowMin = 120
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%v", reverse), func(t *testing.T) {
			d, clock := newPairingDaemon(t, cfg)
			start := clock.Now()
			const gap, periods = 65 * time.Minute, maxSprayPeriodsPerName + 2
			fail := func(i int) {
				clock.t = start.Add(time.Duration(i) * gap)
				exist := mailboxMissing
				if i < 2 {
					exist = mailboxExists
				}
				d.mailSpray.Failure(ip, other, exist)
			}
			for i := range periods {
				if reverse {
					i = periods - 1 - i
				}
				fail(i)
			}
			fail(1) // Another reader repeats the expired answer.
			clock.t = start.Add((periods - 1) * gap)
			checkDelayedSession(t, d, clock, ip, "own@example.com", start.Add(2*gap+time.Minute), false)
		})
	}
}

// The mail reader can pick up a failure after the session was written
// but before the session reader catches up. The saved evidence must
// still distinguish that from a failure written after the login.
func TestSessionAfterBufferedMailFailure(t *testing.T) {
	const ip, mailbox = "203.0.113.72", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, service := range []string{"exim", "dovecot"} {
		for _, order := range []struct {
			name   string
			offset time.Duration
			want   bool
		}{
			{"failure first", -time.Minute, false},
			{"login first", time.Minute, true},
			{"expired before login", -11 * time.Minute, true},
		} {
			t.Run(service+"/"+order.name, func(t *testing.T) {
				cfg := sprayTestConfig("enforce")
				d, clock := newPairingDaemon(t, cfg)
				at := clock.Now().Add(-2 * time.Minute)
				failed := at.Add(order.offset)
				if service == "exim" {
					line := sessionEximFailure(ip, mailbox, failed)
					d.handleEximLine(line, alert.Observation{Producer: string(checkpolicy.ProducerEximLog), ObservedAt: clock.Now()}, cfg)
				} else {
					obs := trustedMailObs
					obs.ObservedAt = failed
					line := failed.Format(time.RFC3339) + makeDovecotFailLine("imap", ip, mailbox)[len(time.Stamp):]
					d.handleMailLine(line, obs, cfg)
				}
				m := checkDelayedSession(t, d, clock, ip, mailbox, at, order.want)
				if failed, _ := m.FailedOn(ip, mailbox, 0); !failed {
					t.Fatal("mail reader did not save the failure")
				}
			})
		}
	}
}

// A name that did not fit in the spray history still has a log time.
// Only evidence logged by the time of this session can disqualify it.
func TestDelayedSessionAtMailNameLimit(t *testing.T) {
	const ip, mailbox = "203.0.113.76", "alice@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, earlier := range []bool{false, true} {
		t.Run(fmt.Sprintf("earlier=%v", earlier), func(t *testing.T) {
			cfg := sprayTestConfig("off")
			d, clock := newPairingDaemon(t, cfg)
			at := clock.Now().Add(-2 * time.Minute)
			fail := func(account string, when time.Time) {
				line := sessionEximFailure(ip, account, when)
				d.handleEximLine(line, alert.Observation{Producer: string(checkpolicy.ProducerEximLog), ObservedAt: clock.Now()}, cfg)
			}
			for i := range maxSprayNamesPerIP + 1 {
				fail(fmt.Sprintf("user%d@example.com", i), at.Add(time.Minute))
			}
			if earlier {
				fail(mailbox, at.Add(-time.Minute))
			}
			restored := checkDelayedSession(t, d, clock, ip, mailbox, at, !earlier)
			for _, m := range []*mailSpray{d.mailSpray, restored} {
				if failed, _ := m.FailedOn(ip, "unseen@example.com", 0); !failed {
					t.Fatal("setup did not reach the name limit")
				}
			}
		})
	}
}

// cPanel and Exim log whole seconds. A tie must not make a session a
// trusted login solely because its log happened to be registered first.
func TestSessionReplaySameSecondAsMailGuesses(t *testing.T) {
	resetPurgeTrackerState()
	t.Cleanup(resetPurgeTrackerState)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	const ip, mailbox = "203.0.113.73", "own@example.com"
	cfg := sprayTestConfig("enforce")
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	for _, delay := range []time.Duration{0, time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			d := sessionLogDaemon(cfg)
			failed := at.Add(delay)
			var sources []backlogSource
			for _, spec := range d.fixedLogSpecs(platform.Info{Panel: platform.PanelCPanel}, d.handleEximLine, true) {
				switch {
				case spec.producer == checkpolicy.ProducerEximLog:
					sources = append(sources, backlogSource{spec.path, func(next func(time.Time) bool) {
						if next(failed) {
							line := sessionEximFailure(ip, mailbox, failed)
							spec.observed(line, alert.Observation{Producer: string(spec.producer), ObservedAt: failed}, cfg)
						}
					}})
				case filepath.Base(spec.path) == "session_log":
					sources = append(sources, backlogSource{spec.path, func(next func(time.Time) bool) {
						if next(at) {
							spec.handler(geoSessionLine(at, ip, mailbox), cfg)
						}
					}})
				}
			}
			replayInOrder(sources, nil)
			if failed, _ := d.mailSpray.FailedOn(ip, mailbox, 0); !failed {
				t.Fatal("replay lost the mail failure")
			}
			noStanding(t, d.knownCustomers, ip)
			if hit := mustLookup(t, d.knownCustomers, ip); !hit.At.Equal(at) || d.trustedMailLoginSince(ip, at) {
				t.Errorf("replay should keep only the login summary: %+v", hit)
			}
		})
	}
}

// A compromise can withdraw standing while the session reader checks
// whether the address belongs to the host.
func TestSessionCannotRenewRevokedStanding(t *testing.T) {
	const ip, mailbox = "192.0.2.78", "alice@example.com"
	cfg := sprayTestConfig("enforce")
	d := New(cfg, nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	r, addr, ok := parseSessionNew(sessionNewLine("webmaild", ip, mailbox))
	if !ok {
		t.Fatal("webmail login not parsed")
	}
	k := d.knownCustomers
	k.now = func() time.Time { return r.At }
	d.mailSpray.now = func() time.Time { return r.At.Add(-time.Minute) }
	k.NoteTrusted(ip, knownCustomerWebmail, mailbox, r.At.Add(-time.Hour), serviceLog)
	d.mailSpray.Failure(ip, mailbox, mailboxExists)
	k.isInfra = func(string) bool {
		if k.Revoke(mailbox) != 1 {
			t.Fatal("standing was not revoked")
		}
		return false
	}
	d.noteSessionCustomer(r, addr, cfg)
	noStanding(t, k, ip)
	if d.trustedMailLoginSince(ip, r.At.Add(-time.Hour)) {
		t.Error("revoked standing was renewed by a login after guesses")
	}
	if hit := mustLookup(t, k, ip); !hit.At.Equal(r.At) {
		t.Errorf("summary lost the session: %+v", hit)
	}
}

// Everyone behind a shared proxy would get the standing of one webmail user.
func TestWebmailLoginThroughTrustedProxyEarnsNoStanding(t *testing.T) {
	resetPurgeTrackerState()
	t.Cleanup(resetPurgeTrackerState)
	const proxy = "198.51.100.8"
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{proxy}
	d := New(cfg, nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d.knownCustomers.now = func() time.Time { return time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC) }
	r, ip, _ := parseSessionNew(sessionNewLine("webmaild", proxy, "own@example.com"))
	d.noteSessionCustomer(r, ip, cfg)
	if d.knownCustomers.hasStanding(proxy) {
		t.Error("a proxy address has customer standing")
	}
	if d.trustedMailLoginSince(proxy, r.At) {
		t.Error("a proxy address earned a reputation exemption")
	}
	if _, ok := d.knownCustomers.Lookup(proxy); !ok {
		t.Error("block summaries lost the login")
	}
}

// Neither the receipt time nor another user's session is proof that the
// mailbox owner signed in.
func TestWebmailSessionWithoutVerifiedLoginIsSummaryOnly(t *testing.T) {
	const ip, mailbox = "198.51.100.75", "alice@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	now := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	login := geoSessionLine(now, ip, mailbox)
	for name, line := range map[string]string{
		"undated":            strings.Replace(login, "2026-11-05", "unknown", 1),
		"future":             geoSessionLine(now.Add(time.Hour), ip, mailbox),
		"API":                strings.Replace(login, "handle_form_login", "create_user_session", 1),
		"possessed":          strings.Replace(login, "possessed=0", "possessed=1", 1),
		"reseller":           strings.Replace(login, "creator="+mailbox, "creator=reseller", 1),
		"conflicting method": login + ",method=create_session",
		"conflicting owner":  login + ",possessed=1",
		"conflicting app":    login + ",app=whostmgrd",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := sprayTestConfig("enforce")
			d := New(cfg, nil, nil, "")
			d.knownCustomers.now = func() time.Time { return now }
			r, addr, ok := parseSessionNew(line)
			if !ok {
				t.Fatal("webmail session not parsed")
			}
			d.noteSessionCustomer(r, addr, cfg)
			noStanding(t, d.knownCustomers, ip)
			if d.trustedMailLoginSince(ip, now.Add(-time.Hour)) {
				t.Error("unverified session granted a reputation exemption")
			}
			if hit := mustLookup(t, d.knownCustomers, ip); hit.Kind != knownCustomerWebmail || hit.Account != mailbox || !hit.At.Equal(now) {
				t.Errorf("summary lost the session: %+v", hit)
			}
		})
	}
}

// Mail logins cannot vouch for a name that the shared history would
// truncate or discard. Session logins use the same history.
func TestSessionCannotTrustAnUnusableAccount(t *testing.T) {
	const ip = "192.0.2.75"
	cfg := sprayTestConfig("enforce")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, account := range []string{"bad\xff", strings.Repeat("x", maxSprayMailboxBytes+1)} {
		d := New(cfg, nil, nil, "")
		r, addr, ok := parseSessionNew(sessionNewLine("webmaild", ip, account))
		if !ok {
			t.Fatal("account missing from the session")
		}
		d.knownCustomers.now = func() time.Time { return r.At }
		d.noteSessionCustomer(r, addr, cfg)
		noStanding(t, d.knownCustomers, ip)
		if d.trustedMailLoginSince(ip, r.At) {
			t.Errorf("unusable account of length %d granted a reputation exemption", len(account))
		}
	}
}

// A stale device never logs in to the mailbox it fails on. An address that
// failed on one mailbox and then cracked it is an attacker, whatever account
// it opens next.
func TestSessionAfterCrackedMailboxEarnsNoStanding(t *testing.T) {
	const ip, victim, own = "203.0.113.79", "victim@example.com", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	prior := at.Add(-24 * time.Hour)
	for _, tc := range []struct {
		name, service, account string
		standing, want         bool
	}{
		{"own webmail", "webmaild", own, false, false},
		{"own hosting account", "cpaneld", "alice", false, false},
		{"own webmail with standing", "webmaild", own, true, true},
		{"another account with standing", "cpaneld", "alice", true, true},
		{"cracked mailbox with standing", "webmaild", victim, true, false},
		{"cracked mailbox alias with standing", "webmaild", "victim+example.com", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := sprayTestConfig("enforce")
			d := New(cfg, nil, nil, "")
			clock := &staticClock{t: at.Add(-time.Minute)}
			d.knownCustomers.now, d.mailSpray.now = clock.Now, clock.Now
			if tc.standing {
				d.knownCustomers.NoteTrusted(ip, knownCustomerWebmail, own, prior, serviceLog)
			}
			d.mailSpray.Failure(ip, victim, mailboxExists)
			d.mailSpray.RevokeTrust(ip, victim)
			clock.advance(time.Minute)
			r, addr, ok := parseSessionNew(sessionNewLine(tc.service, ip, tc.account))
			if !ok {
				t.Fatal("setup: the session line was not read")
			}
			d.noteSessionCustomer(r, addr, cfg)
			if got := d.trustedMailLoginSince(ip, at); got != tc.want {
				t.Errorf("login earned or renewed standing = %v, want %v", got, tc.want)
			}
			if got := d.knownCustomers.hasStanding(ip); got != tc.standing {
				t.Errorf("standing = %v, want %v", got, tc.standing)
			}
			if tc.standing && !tc.want {
				saved, _ := d.knownCustomers.Changes()
				if got := saved[ip]; got.MailAccount != own || !got.MailAt.Equal(prior) {
					t.Errorf("cracked login changed saved standing to %q at %v", got.MailAccount, got.MailAt)
				}
			}
			if hit := mustLookup(t, d.knownCustomers, ip); hit.Account != tc.account || !hit.At.Equal(at) {
				t.Errorf("wrong session summary: %+v", hit)
			}
		})
	}
}

func TestDelayedSessionChecksCracksAtLogin(t *testing.T) {
	const ip, victim, own = "203.0.113.79", "victim@example.com", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	for _, tc := range []struct {
		name, failed, revoked, login string
		failure, crack               time.Duration
		want                         bool
	}{
		{"before both", victim, victim, victim, time.Minute, 2 * time.Minute, true},
		{"before crack", victim, victim, own, -time.Minute, time.Minute, true},
		{"same logged second", victim, victim, own, -time.Minute, time.Millisecond, false},
		{"revoked alias", victim, "victim%example.com.", own, -time.Minute, -time.Second, false},
		{"different aliases", "victim+example.com", "victim%example.com", own, -time.Minute, -time.Second, false},
		{"unrelated crack", "other@example.com", victim, own, -time.Minute, -time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
			at := clock.Now()
			clock.t = at.Add(tc.failure)
			d.mailSpray.Failure(ip, tc.failed, mailboxExists)
			clock.t = at.Add(tc.crack)
			d.mailSpray.RevokeTrust(ip, tc.revoked)
			clock.t = at.Add(time.Hour)
			checkDelayedSession(t, d, clock, ip, tc.login, at, tc.want)
		})
	}
}

// A stale password after an operator release does not belong to the
// earlier crack. The cracked mailbox itself still cannot earn standing.
func TestSessionAfterReleaseKeepsOnlyTheCrackedMailboxRevoked(t *testing.T) {
	const ip, victim = "203.0.113.79", "victim@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, login := range []string{victim, "own@example.com"} {
		t.Run(login, func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
			d.mailSpray.Failure(ip, victim, mailboxExists)
			d.mailSpray.RevokeTrust(ip, victim)
			d.mailSpray.Forget(ip)
			clock.advance(time.Minute)
			d.mailSpray.Failure(ip, victim, mailboxExists)
			clock.advance(time.Hour)
			checkDelayedSession(t, d, clock, ip, login, clock.Now(), login != victim)
		})
	}
}

func TestSessionCannotRenewOverflowCrack(t *testing.T) {
	const ip, victim, own = "203.0.113.79", "victim@example.com", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	cfg := sprayTestConfig("enforce")
	d, clock := newPairingDaemon(t, cfg)
	d.knownCustomers.NoteTrusted(ip, knownCustomerWebmail, own, clock.Now(), serviceLog)
	for i := range maxSprayNamesPerIP {
		d.mailSpray.RevokeTrust(ip, fmt.Sprintf("other%d@example.com", i))
	}
	clock.advance(time.Minute)
	d.mailSpray.Failure(ip, victim, mailboxExists)
	d.mailSpray.RevokeTrust(ip, victim)
	d.mailSpray.Forget(ip)
	clock.advance(time.Minute)
	d.mailSpray = restartSpray(t, d.mailSpray, clock)
	r, addr, ok := parseSessionNew(geoSessionLine(clock.Now(), ip, victim))
	if !ok {
		t.Fatal("webmail login not parsed")
	}
	d.noteSessionCustomer(r, addr, cfg)
	if account, held := d.knownCustomers.Standing(netip.MustParseAddr(ip)); !held || account != own || d.trustedMailLoginSince(ip, r.At) {
		t.Errorf("cracked login changed standing to %q, held = %v", account, held)
	}
}

// A mail login follows the same rule: cracking one mailbox and then logging
// in to another earns no customer standing on any mail protocol.
func TestMailLoginAfterCrackedMailboxEarnsNoStanding(t *testing.T) {
	const ip, victim, own = "203.0.113.80", "victim@example.com", "own@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, crack := range []bool{false, true} {
		for _, prior := range []bool{false, true} {
			for _, proto := range []string{"imap", "pop3", "managesieve", "smtp"} {
				t.Run(fmt.Sprintf("crack=%v/prior=%v/%s", crack, prior, proto), func(t *testing.T) {
					d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
					wireTestMailLoginHistory(d, clock)
					before := clock.Now().Add(-24 * time.Hour)
					if prior {
						d.knownCustomers.NoteTrusted(ip, knownCustomerWebmail, own, before, serviceLog)
					}
					obs := trustedMailObs
					for range 3 {
						obs.ObservedAt = clock.Now()
						d.mailAuthTracker.RecordObserved(ip, victim, obs)
						clock.advance(time.Second)
					}
					if crack {
						d.mailAuthTracker.RecordSuccess(ip, victim)
						if _, held := d.knownCustomers.Standing(netip.MustParseAddr(ip)); held != prior {
							t.Fatalf("setup: the cracked login left standing = %v", held)
						}
						clock.advance(time.Second)
					}
					if proto == "smtp" {
						d.smtpAuthTracker.RecordSuccess(ip, own)
					} else {
						line := clock.Now().Format(time.RFC3339) + makeDovecotSuccessLine(proto, ip, own)[len(time.Stamp):]
						d.handleMailLine(line, trustedMailObs, d.currentCfg())
						if !d.mailAuthTracker.ExportGoodSource()[ip][own].Last.Equal(clock.Now()) {
							t.Error("clean login lost its good source history")
						}
					}
					if !hasRow(d.loginStanding, ip, own) || !d.mailSpray.Export().Trust[ip][own].Last.Equal(clock.Now()) {
						t.Error("clean login lost its login standing row or spray trust")
					}
					if got, want := d.knownCustomers.hasStanding(ip), prior || !crack; got != want {
						t.Errorf("standing = %v, want %v", got, want)
					}
					if got, want := d.trustedMailLoginSince(ip, clock.Now()), prior || !crack; got != want {
						t.Errorf("login earned or renewed standing = %v, want %v", got, want)
					}
				})
			}
		}
	}
}

// The replay clock can move backwards. Check the crack at receipt, but
// keep the login's own timestamp for the summary and reputation history.
func TestMailLoginChecksCracksAtReceipt(t *testing.T) {
	const ip, own = "203.0.113.81", "own@example.com"
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, tc := range []struct {
		name  string
		crack time.Duration
		want  bool
	}{
		{"crack before receipt", -time.Second, false},
		{"same second", time.Millisecond, false},
		{"later crack", time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
			wireTestMailLoginHistory(d, clock)
			receipt := clock.Now()
			logged := receipt.Add(-time.Hour)
			clock.t = receipt.Add(-time.Minute)
			d.mailSpray.Failure(ip, "victim+example.com", mailboxExists)
			clock.t = receipt.Add(tc.crack)
			d.mailSpray.RevokeTrust(ip, "victim@example.com")
			clock.t = receipt
			d.mailAuthTracker.recordSuccessAt(ip, own, logged, knownCustomerPOP, true)
			if got := d.knownCustomers.hasStanding(ip); got != tc.want {
				t.Errorf("standing = %v, want %v", got, tc.want)
			}
			if d.trustedMailLoginSince(ip, logged) != tc.want || d.trustedMailLoginSince(ip, logged.Add(time.Second)) {
				t.Errorf("wrong trusted login history for login at %v", logged)
			}
			if hit := mustLookup(t, d.knownCustomers, ip); hit.Kind != knownCustomerPOP || hit.Account != own || !hit.At.Equal(logged) {
				t.Errorf("wrong login summary: %+v", hit)
			}
		})
	}
}

// Off cPanel, a plus sign in a login can be part of a different account.
func TestMailLoginKeepsLiteralNamesSeparate(t *testing.T) {
	const ip, literal, own = "203.0.113.84", "victim+example.com", "own@example.com"
	useHost(t, platform.PanelNone, platform.MTAPostfix)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
	wireTestMailLoginHistory(d, clock)
	d.mailSpray.Failure(ip, literal, mailboxExists)
	d.mailSpray.RevokeTrust(ip, "victim@example.com")
	clock.advance(time.Minute)
	d.mailAuthTracker.RecordSuccess(ip, own)
	mustStanding(t, d.knownCustomers, ip, own)
	d.operatorReleased(ip)
	clock.advance(time.Minute)
	d.smtpAuthTracker.RecordSuccess(ip, literal)
	mustStanding(t, d.knownCustomers, ip, literal)
}

func TestMailLoginToCrackedMailboxAlias(t *testing.T) {
	const ip, alias, mailbox, own = "203.0.113.82", "victim%example.com", "victim@example.com", "own@example.com"
	useHost(t, platform.PanelCPanel, platform.MTAExim)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	for _, tc := range []struct{ release, saved bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		t.Run(fmt.Sprintf("release=%v/saved=%v", tc.release, tc.saved), func(t *testing.T) {
			d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
			wireTestMailLoginHistory(d, clock)
			if !tc.release {
				d.knownCustomers.NoteTrusted(ip, knownCustomerIMAP, own, clock.Now().Add(-time.Hour), syslogFed)
			}
			if tc.saved {
				// Older releases saved an IMAP crack under the typed name only.
				d.mailSpray.Failure(ip, alias, mailboxExists)
				d.mailSpray.RevokeTrust(ip, alias)
			} else {
				for range 2 {
					d.mailAuthTracker.RecordObserved(ip, alias, trustedMailObs)
				}
				onlyCheck(t, d.mailAuthTracker.RecordSuccess(ip, alias), "mail_account_compromised")
			}
			if tc.release {
				d.operatorReleased(ip)
			}
			clock.advance(time.Minute)
			d.smtpAuthTracker.RecordSuccess(ip, mailbox)
			// The trackers refuse a login to a mailbox they saw cracked.
			// They accept one known only by the typed name, and the
			// customer check has to refuse it.
			if hasRow(d.loginStanding, ip, mailbox) != tc.saved {
				t.Fatalf("SMTP tracker accepted the login = %v, want %v", !tc.saved, tc.saved)
			}
			if d.trustedMailLoginSince(ip, clock.Now()) {
				t.Error("another spelling of a cracked mailbox granted or renewed standing")
			}
			if tc.release {
				noStanding(t, d.knownCustomers, ip)
				clock.advance(time.Second)
				d.smtpAuthTracker.RecordSuccess(ip, own)
			}
			mustStanding(t, d.knownCustomers, ip, own)
		})
	}
}

// Aged spray trust can still make a login clean after the episode ends,
// while the spray history no longer identifies every cracked mailbox.
func TestMailLoginAfterCrackOverflow(t *testing.T) {
	const ip, own, victim = "203.0.113.83", "own@example.com", "victim@example.com"
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d, clock := newPairingDaemon(t, sprayTestConfig("enforce"))
	wireTestMailLoginHistory(d, clock)
	ageTrust(t, d.mailSpray, clock, ip, own)
	for i := range maxSprayNamesPerIP {
		d.mailSpray.RevokeTrust(ip, walkedMailbox(i))
	}
	d.mailSpray.Failure(ip, victim, mailboxExists)
	d.mailSpray.RevokeTrust(ip, victim)
	clock.advance(d.mailAuthTracker.slowWindow + time.Minute)
	d.mailAuthTracker.RecordSuccess(ip, own)
	if !hasRow(d.loginStanding, ip, own) {
		t.Fatal("tracker did not accept the clean login")
	}
	noStanding(t, d.knownCustomers, ip)
}
